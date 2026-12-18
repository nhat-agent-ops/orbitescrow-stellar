"""OrbitEscrow test suite (stdlib unittest, fully offline).

Run: python3 -m unittest discover -s tests -v
"""
import copy
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from orbitescrow import ed25519, xdr
from orbitescrow.cli import build_signed_payment
from orbitescrow.invoice import (create_invoice, memo_for, validate_invoice,
                                xlm_to_stroops)
from orbitescrow.strkey import decode, encode, is_valid
from orbitescrow.verify import ReplayStore, verify_payment



def horizon_fixture(invoice, payer, tx_hash, **tx_overrides):
    created = datetime.fromtimestamp(invoice["created_at"] + 5,
                                     tz=timezone.utc).isoformat()
    tx = {"hash": tx_hash, "successful": True, "memo_type": "text",
          "memo": invoice["memo"], "source_account": payer,
          "created_at": created}
    tx.update(tx_overrides)
    ops = [{"type": "payment", "from": payer, "to": invoice["destination"],
            "amount": invoice["amount_xlm"], "asset_type": "native",
            "transaction_hash": tx_hash}]
    return tx, ops


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        seed = bytes([
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
            0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
            0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ])
        pub = ed25519.public_key(seed)
        self.assertEqual(pub.hex(),
                         "d75a980182b10ab7d54bfed3c964073a"
                         "0ee172f3daa62325af021a68f707511a")
        sig = ed25519.sign(seed, b"")
        self.assertEqual(sig.hex(),
                         "e5564300c360ac729086e2cc806e828a"
                         "84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46b"
                         "d25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519.verify(pub, b"", sig))
        self.assertFalse(ed25519.verify(pub, b"x", sig))


class TestStrKey(unittest.TestCase):
    def test_roundtrip_and_checksum(self):
        raw = bytes(range(32))
        for kind in ("G", "S"):
            text = encode(kind, raw)
            self.assertEqual(len(text), 56)
            self.assertTrue(text.startswith(kind))
            self.assertEqual(decode(text, kind), raw)
            broken = text[:-1] + ("A" if text[-1] != "A" else "B")
            self.assertFalse(is_valid(broken, kind))

    def test_wrong_kind_rejected(self):
        text = encode("G", bytes(32))
        with self.assertRaises(ValueError):
            decode(text, "S")


class TestInvoice(unittest.TestCase):
    def setUp(self):
        self.seller = encode("G", ed25519.public_key(b"\x01" * 32))

    def test_memo_binding(self):
        inv = create_invoice(self.seller, "2.5", invoice_id="job42",
                             ttl_seconds=600, now=1_700_000_000)
        self.assertLessEqual(len(inv["memo"].encode()), 28)
        self.assertEqual(inv["memo"], memo_for(inv))
        self.assertEqual(inv["amount_stroops"], 25_000_000)
        validate_invoice(inv)

    def test_tampered_amount_detected(self):
        inv = create_invoice(self.seller, "2.5", invoice_id="job42",
                             now=1_700_000_000)
        inv["amount_stroops"] = 1
        with self.assertRaises(ValueError):
            validate_invoice(inv)

    def test_amount_precision(self):
        self.assertEqual(xlm_to_stroops("0.0000001"), 1)
        with self.assertRaises(ValueError):
            xlm_to_stroops("0.00000001")
        with self.assertRaises(ValueError):
            xlm_to_stroops("0")
        with self.assertRaises(ValueError):
            create_invoice("GNOTREAL", "1")


class TestPaymentEnvelope(unittest.TestCase):
    def setUp(self):
        self.seller = encode("G", ed25519.public_key(b"\x02" * 32))
        self.payer_secret = encode("S", b"\x03" * 32)
        self.payer = encode("G", ed25519.public_key(b"\x03" * 32))
        self.invoice = create_invoice(self.seller, "2.5", invoice_id="job42",
                                      ttl_seconds=600, now=1_700_000_000)

    def test_sign_decode_verify_roundtrip(self):
        payment = build_signed_payment(self.invoice, self.payer_secret, 7)
        decoded = xdr.decode_payment_envelope(payment["envelope_xdr"])
        self.assertEqual(decoded["source_account"], self.payer)
        self.assertEqual(decoded["destination"], self.seller)
        self.assertEqual(decoded["amount_stroops"], 25_000_000)
        self.assertEqual(decoded["memo"], self.invoice["memo"])
        self.assertEqual(decoded["sequence"], 7)
        self.assertEqual(xdr.tx_hash(decoded["tx_xdr"]).hex(),
                         payment["tx_hash"])
        self.assertTrue(xdr.verify_envelope_signature(decoded))

    def test_hash_binds_amount_and_memo(self):
        a = build_signed_payment(self.invoice, self.payer_secret, 7)
        other = create_invoice(self.seller, "2.6", invoice_id="job43",
                               ttl_seconds=600, now=1_700_000_000)
        b = build_signed_payment(other, self.payer_secret, 7)
        self.assertNotEqual(a["tx_hash"], b["tx_hash"])


class TestVerifyAndReplay(unittest.TestCase):
    def setUp(self):
        self.seller = encode("G", ed25519.public_key(b"\x02" * 32))
        self.payer = encode("G", ed25519.public_key(b"\x03" * 32))
        self.invoice = create_invoice(self.seller, "2.5", invoice_id="job42",
                                      ttl_seconds=600, now=1_700_000_000)
        self.tx_hash = "ab" * 32
        self.tmp = tempfile.TemporaryDirectory()
        self.store_path = os.path.join(self.tmp.name, "replay.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_settles_then_replay_blocked(self):
        tx, ops = horizon_fixture(self.invoice, self.payer, self.tx_hash)
        report = verify_payment(self.invoice, tx, ops,
                                ReplayStore(self.store_path))
        self.assertTrue(report["settled"])
        self.assertEqual(report["escrow_decision"], "RELEASE")
        again = verify_payment(self.invoice, tx, ops,
                               ReplayStore(self.store_path))
        self.assertFalse(again["settled"])
        self.assertEqual(again["escrow_decision"], "HOLD")
        failed = {c["check"] for c in again["checks"] if not c["ok"]}
        self.assertIn("tx_hash_not_replayed", failed)
        self.assertIn("invoice_not_already_settled", failed)

    def test_wrong_amount_destination_memo_expired_failed(self):
        cases = []
        tx, ops = horizon_fixture(self.invoice, self.payer, self.tx_hash)
        bad_ops = copy.deepcopy(ops); bad_ops[0]["amount"] = "2.4"
        cases.append((tx, bad_ops))
        bad_ops = copy.deepcopy(ops)
        bad_ops[0]["to"] = encode("G", ed25519.public_key(b"\x09" * 32))
        cases.append((tx, bad_ops))
        tx2, ops2 = horizon_fixture(self.invoice, self.payer, self.tx_hash,
                                    memo="orb1:job42:0000000000")
        cases.append((tx2, ops2))
        late = datetime.fromtimestamp(self.invoice["expires_at"] + 10,
                                      tz=timezone.utc).isoformat()
        tx3, ops3 = horizon_fixture(self.invoice, self.payer, self.tx_hash,
                                    created_at=late)
        cases.append((tx3, ops3))
        tx4, ops4 = horizon_fixture(self.invoice, self.payer, self.tx_hash,
                                    successful=False)
        cases.append((tx4, ops4))
        for i, (tx_i, ops_i) in enumerate(cases):
            store = ReplayStore(os.path.join(self.tmp.name, f"r{i}.json"))
            report = verify_payment(self.invoice, tx_i, ops_i, store)
            self.assertFalse(report["settled"], f"case {i} must not settle")
            self.assertEqual(report["escrow_decision"], "HOLD")

    def test_same_tx_cannot_settle_second_invoice(self):
        tx, ops = horizon_fixture(self.invoice, self.payer, self.tx_hash)
        verify_payment(self.invoice, tx, ops, ReplayStore(self.store_path))
        other = create_invoice(self.seller, "2.5", invoice_id="job99",
                               ttl_seconds=600, now=1_700_000_000)
        tx2, ops2 = horizon_fixture(other, self.payer, self.tx_hash)
        report = verify_payment(other, tx2, ops2,
                                ReplayStore(self.store_path))
        self.assertFalse(report["settled"])


if __name__ == "__main__":
    unittest.main()
