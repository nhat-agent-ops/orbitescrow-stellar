"""OrbitEscrow CLI: AI-agent invoice payments + escrow release on Stellar.

Commands: keygen | fund | invoice | pay | verify | decode | demo
Everything except fund / pay --live / verify --live works fully offline.
Testnet only by design: the signing passphrase is the Stellar testnet one.
"""
import argparse
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone

from . import ed25519, horizon, xdr
from .invoice import create_invoice, load_invoice, save_invoice, stroops_to_xlm
from .strkey import encode as strkey_encode
from .verify import ReplayStore, verify_payment


def _print(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def _keypair():
    seed = secrets.token_bytes(32)
    pub = ed25519.public_key(seed)
    return seed, strkey_encode("G", pub), strkey_encode("S", seed)


def cmd_keygen(args):
    _, address, secret = _keypair()
    if args.out:
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"address": address, "secret": secret,
                       "network": "testnet"}, fh, indent=2)
        _print({"address": address, "secret_saved_to": args.out,
                "warning": "testnet key only - never fund it with real XLM"})
    else:
        _print({"address": address, "secret": secret,
                "warning": "testnet key only - never fund it with real XLM"})
    return 0


def cmd_fund(args):
    result = horizon.fund_with_friendbot(args.address)
    _print({"funded": args.address, "friendbot_tx": result.get("hash"),
            "successful": result.get("successful")})
    return 0


def cmd_invoice(args):
    invoice = create_invoice(args.destination, args.amount,
                             description=args.description or "",
                             invoice_id=args.invoice_id,
                             ttl_seconds=args.ttl)
    if args.out:
        save_invoice(invoice, args.out)
    _print(invoice)
    return 0


def _load_secret(args):
    if args.secret_file:
        with open(args.secret_file, encoding="utf-8") as fh:
            data = json.load(fh)
        return data["secret"] if isinstance(data, dict) else str(data).strip()
    secret = os.environ.get("ORBIT_SECRET", "")
    if not secret:
        raise SystemExit("set ORBIT_SECRET or pass --secret-file (testnet S... key)")
    return secret


def build_signed_payment(invoice, secret, sequence):
    seed = xdr.seed_raw(secret)
    source_pub = ed25519.public_key(seed)
    tx = xdr.build_payment_tx(
        source_pub, xdr.account_raw(invoice["destination"]),
        invoice["amount_stroops"], sequence, invoice["memo"],
    )
    envelope_b64, tx_hash = xdr.sign_envelope(tx, seed)
    return {
        "invoice_id": invoice["invoice_id"],
        "source_account": strkey_encode("G", source_pub),
        "destination": invoice["destination"],
        "amount_xlm": invoice["amount_xlm"],
        "memo": invoice["memo"],
        "sequence": sequence,
        "tx_hash": tx_hash,
        "envelope_xdr": envelope_b64,
        "network": "testnet",
    }


def cmd_pay(args):
    invoice = load_invoice(args.invoice)
    secret = _load_secret(args)
    seed = xdr.seed_raw(secret)
    source = strkey_encode("G", ed25519.public_key(seed))
    if args.live:
        sequence = horizon.next_sequence(source)
    elif args.sequence is not None:
        sequence = args.sequence
    else:
        raise SystemExit("offline pay needs --sequence N (or use --live)")
    payment = build_signed_payment(invoice, secret, sequence)
    if args.out:
        # Persist before submitting: if the submit response times out, the
        # tx may still have landed and tx_hash is how you check on Horizon.
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payment, fh, indent=2)
    if args.live:
        result = horizon.submit(payment["envelope_xdr"])
        payment["submitted"] = True
        payment["horizon"] = {"hash": result.get("hash"),
                              "successful": result.get("successful"),
                              "ledger": result.get("ledger")}
    else:
        payment["submitted"] = False
        payment["note"] = ("signed offline; submit envelope_xdr to Horizon "
                           "testnet POST /transactions to broadcast")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payment, fh, indent=2)
    _print(payment)
    return 0


def cmd_verify(args):
    invoice = load_invoice(args.invoice)
    if args.live:
        tx = horizon.load_transaction(args.tx_hash)
        operations = horizon.load_operations(args.tx_hash)
    elif args.horizon_json:
        with open(args.horizon_json, encoding="utf-8") as fh:
            saved = json.load(fh)
        tx, operations = saved["transaction"], saved["operations"]
    else:
        raise SystemExit("verify needs --live --tx-hash HASH or --horizon-json FILE")
    report = verify_payment(invoice, tx, operations, ReplayStore(args.replay_store))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    _print(report)
    return 0 if report["settled"] else 2


def cmd_decode(args):
    with open(args.payment, encoding="utf-8") as fh:
        payment = json.load(fh)
    decoded = xdr.decode_payment_envelope(payment["envelope_xdr"])
    _print({
        "source_account": decoded["source_account"],
        "destination": decoded["destination"],
        "amount_xlm": stroops_to_xlm(decoded["amount_stroops"]),
        "amount_stroops": decoded["amount_stroops"],
        "memo": decoded["memo"],
        "sequence": decoded["sequence"],
        "fee_stroops": decoded["fee_stroops"],
        "tx_hash": xdr.tx_hash(decoded["tx_xdr"]).hex(),
        "signature_valid": xdr.verify_envelope_signature(decoded),
    })
    return 0


def cmd_demo(args):
    """Offline end-to-end: invoice -> signed payment -> verify -> replay block.

    The Horizon record here is SIMULATED from the real signed envelope so the
    full verification path runs without network. It is labelled as such and
    is never presented as a testnet transaction. Use fund/pay --live/
    verify --live on an open network for the real testnet flow.
    """
    os.makedirs(args.out_dir, exist_ok=True)
    _, seller, _ = _keypair()
    _, payer, payer_secret = _keypair()
    invoice = create_invoice(seller, "2.5",
                             description="AI agent data-labeling job #42",
                             invoice_id="demo42", ttl_seconds=3600)
    payment = build_signed_payment(invoice, payer_secret, sequence=1)
    created = datetime.fromtimestamp(invoice["created_at"] + 5,
                                     tz=timezone.utc).isoformat()
    simulated_horizon = {
        "simulated": True,
        "note": "offline fixture derived from the signed envelope, NOT a "
                "live testnet record",
        "transaction": {
            "hash": payment["tx_hash"], "successful": True,
            "memo_type": "text", "memo": invoice["memo"],
            "source_account": payer, "created_at": created,
        },
        "operations": [{
            "type": "payment", "from": payer, "to": seller,
            "amount": invoice["amount_xlm"], "asset_type": "native",
            "transaction_hash": payment["tx_hash"],
        }],
    }
    store_path = os.path.join(args.out_dir, "replay-store.json")
    if os.path.exists(store_path):
        os.remove(store_path)
    report = verify_payment(invoice, simulated_horizon["transaction"],
                            simulated_horizon["operations"],
                            ReplayStore(store_path))
    replay_report = verify_payment(invoice, simulated_horizon["transaction"],
                                   simulated_horizon["operations"],
                                   ReplayStore(store_path))
    files = {"invoice.json": invoice, "payment.json": payment,
             "simulated-horizon.json": simulated_horizon,
             "verification-report.json": report,
             "replay-attempt-report.json": replay_report}
    for name, obj in files.items():
        with open(os.path.join(args.out_dir, name), "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, ensure_ascii=False)
    _print({
        "demo": "offline end-to-end (simulated Horizon record, labelled)",
        "seller": seller, "payer": payer,
        "invoice_id": invoice["invoice_id"], "memo": invoice["memo"],
        "amount_xlm": invoice["amount_xlm"],
        "signed_tx_hash": payment["tx_hash"],
        "settled": report["settled"],
        "escrow_decision": report["escrow_decision"],
        "replay_attempt_settled": replay_report["settled"],
        "replay_attempt_decision": replay_report["escrow_decision"],
        "files_written_to": args.out_dir,
        "live_next_steps": [
            "python3 -m orbitescrow keygen --out payer.json",
            "python3 -m orbitescrow fund <payer G... address>",
            "python3 -m orbitescrow invoice --destination <seller G...> "
            "--amount 2.5 --out invoice.json",
            "python3 -m orbitescrow pay --invoice invoice.json "
            "--secret-file payer.json --live --out payment.json",
            "python3 -m orbitescrow verify --invoice invoice.json --live "
            "--tx-hash <hash from payment.json> --replay-store replay.json",
        ],
    })
    ok = report["settled"] and not replay_report["settled"]
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="orbitescrow", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="generate a testnet keypair")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("fund", help="fund a testnet account via Friendbot")
    p.add_argument("address")
    p.set_defaults(fn=cmd_fund)

    p = sub.add_parser("invoice", help="create a memo-bound invoice")
    p.add_argument("--destination", required=True)
    p.add_argument("--amount", required=True, help="amount in XLM, e.g. 2.5")
    p.add_argument("--description", default="")
    p.add_argument("--invoice-id")
    p.add_argument("--ttl", type=int, default=3600)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_invoice)

    p = sub.add_parser("pay", help="sign (and with --live submit) a payment")
    p.add_argument("--invoice", required=True)
    p.add_argument("--secret-file")
    p.add_argument("--sequence", type=int)
    p.add_argument("--live", action="store_true",
                   help="fetch sequence from Horizon testnet and submit")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_pay)

    p = sub.add_parser("verify", help="verify a payment and decide escrow release")
    p.add_argument("--invoice", required=True)
    p.add_argument("--tx-hash")
    p.add_argument("--live", action="store_true")
    p.add_argument("--horizon-json",
                   help="saved {transaction, operations} JSON for offline verify")
    p.add_argument("--replay-store", default="replay-store.json")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("decode", help="decode+signature-check a signed payment")
    p.add_argument("--payment", required=True)
    p.set_defaults(fn=cmd_decode)

    p = sub.add_parser("demo", help="offline end-to-end demo with reports")
    p.add_argument("--out-dir", default="demo-output")
    p.set_defaults(fn=cmd_demo)

    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except horizon.HorizonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
