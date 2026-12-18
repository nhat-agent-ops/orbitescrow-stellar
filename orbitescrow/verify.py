"""Payment verification + replay protection + escrow release decision.

A payment settles an invoice only if ALL of these hold, checked against the
Horizon transaction record (live or a saved copy):
  1. transaction succeeded on-chain
  2. memo equals the invoice's binding memo exactly
  3. a payment operation pays the invoice destination
  4. that operation is native XLM for exactly the invoice amount (stroops)
  5. the transaction was created before the invoice expired
  6. neither the tx hash nor the invoice has been settled before (replay)
Only then does the escrow decision say RELEASE. Every check is reported in
the JSON report, pass or fail, so an agent (or a judge) can audit it.
"""
import json
import os
import time
from datetime import datetime, timezone

from .invoice import memo_for, validate_invoice, xlm_to_stroops


class ReplayStore:
    """JSON file of settled tx hashes and invoice ids (atomic rewrite)."""

    def __init__(self, path):
        self.path = path
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        else:
            data = {}
        self.tx_hashes = set(data.get("tx_hashes", []))
        self.invoice_ids = set(data.get("invoice_ids", []))

    def seen_tx(self, tx_hash):
        return tx_hash in self.tx_hashes

    def seen_invoice(self, invoice_id):
        return invoice_id in self.invoice_ids

    def record(self, tx_hash, invoice_id):
        self.tx_hashes.add(tx_hash)
        self.invoice_ids.add(invoice_id)
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(
                    {"tx_hashes": sorted(self.tx_hashes),
                     "invoice_ids": sorted(self.invoice_ids)},
                    fh, indent=2,
                )
            os.replace(tmp, self.path)


def _parse_horizon_time(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    return int(datetime.fromisoformat(value.replace("Z", "+00:00"))
               .astimezone(timezone.utc).timestamp())


def verify_payment(invoice: dict, horizon_tx: dict, operations: list,
                   replay: ReplayStore, now: int = None) -> dict:
    validate_invoice(invoice)
    checks = []

    def check(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    tx_hash = horizon_tx.get("hash", "")
    check("tx_successful", horizon_tx.get("successful") is True,
          f"successful={horizon_tx.get('successful')!r}")
    expected_memo = memo_for(invoice)
    check("memo_binding",
          horizon_tx.get("memo_type") == "text"
          and horizon_tx.get("memo") == expected_memo,
          f"memo={horizon_tx.get('memo')!r} expected={expected_memo!r}")

    matching = []
    for op in operations:
        if op.get("type") != "payment":
            continue
        try:
            amount = xlm_to_stroops(op.get("amount", "0"))
        except ValueError:
            continue
        if (op.get("to") == invoice["destination"]
                and op.get("asset_type") == "native"
                and amount == invoice["amount_stroops"]):
            matching.append(op)
    check("payment_destination_amount_asset", len(matching) >= 1,
          f"{len(matching)} payment op(s) pay {invoice['amount_stroops']} stroops "
          f"native XLM to {invoice['destination']}")

    created = _parse_horizon_time(horizon_tx.get("created_at"))
    check("not_expired",
          created is not None and created <= invoice["expires_at"],
          f"tx_created_at={created} invoice_expires_at={invoice['expires_at']}")

    check("tx_hash_not_replayed", bool(tx_hash) and not replay.seen_tx(tx_hash),
          f"tx_hash={tx_hash}")
    check("invoice_not_already_settled",
          not replay.seen_invoice(invoice["invoice_id"]),
          f"invoice_id={invoice['invoice_id']}")

    settled = all(c["ok"] for c in checks)
    if settled:
        replay.record(tx_hash, invoice["invoice_id"])
    return {
        "schema": "orbitescrow.verification/1",
        "invoice_id": invoice["invoice_id"],
        "tx_hash": tx_hash,
        "destination": invoice["destination"],
        "amount_stroops": invoice["amount_stroops"],
        "memo": expected_memo,
        "checks": checks,
        "settled": settled,
        "escrow_decision": "RELEASE" if settled else "HOLD",
        "verified_at": int(time.time()) if now is None else int(now),
    }
