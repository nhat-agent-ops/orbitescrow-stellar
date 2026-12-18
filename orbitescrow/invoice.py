"""Invoices whose Stellar memo cryptographically binds the payment terms.

Memo format (<=28 bytes, Stellar text-memo limit):
    orb1:<invoice_id>:<binding10>
where binding10 is the first 10 hex chars of
    sha256("orb1|invoice_id|destination|amount_stroops|expires_at")
A payer cannot reuse a payment for a different invoice, amount or
destination: any change to the terms changes the memo, and verification
recomputes the binding from the invoice it is asked to settle.
"""
import hashlib
import json
import re
import secrets
import time
from decimal import Decimal, InvalidOperation

from .strkey import is_valid
from .xdr import STROOPS_PER_XLM

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{3,11}$")


def xlm_to_stroops(amount_xlm) -> int:
    try:
        value = Decimal(str(amount_xlm))
    except InvalidOperation as exc:
        raise ValueError(f"invalid XLM amount {amount_xlm!r}") from exc
    stroops = value * STROOPS_PER_XLM
    if stroops != stroops.to_integral_value():
        raise ValueError("amount has more than 7 decimal places (below 1 stroop)")
    if stroops <= 0:
        raise ValueError("amount must be positive")
    return int(stroops)


def stroops_to_xlm(stroops: int) -> str:
    return format((Decimal(stroops) / STROOPS_PER_XLM).normalize(), "f")


def binding_hash(invoice_id, destination, amount_stroops, expires_at) -> str:
    canonical = f"orb1|{invoice_id}|{destination}|{amount_stroops}|{expires_at}"
    return hashlib.sha256(canonical.encode()).hexdigest()


def memo_for(invoice: dict) -> str:
    binding = binding_hash(
        invoice["invoice_id"], invoice["destination"],
        invoice["amount_stroops"], invoice["expires_at"],
    )
    memo = f"orb1:{invoice['invoice_id']}:{binding[:10]}"
    if len(memo.encode()) > 28:
        raise ValueError("invoice_id too long for a 28-byte Stellar memo")
    return memo


def create_invoice(destination: str, amount_xlm, description: str = "",
                   invoice_id: str = None, ttl_seconds: int = 3600,
                   now: int = None) -> dict:
    if not is_valid(destination, "G"):
        raise ValueError("destination is not a valid Stellar G... address")
    invoice_id = invoice_id or secrets.token_hex(4)
    if not _ID_RE.match(invoice_id):
        raise ValueError("invoice_id must match [a-z0-9][a-z0-9-]{3,11}")
    created = int(time.time()) if now is None else int(now)
    invoice = {
        "schema": "orbitescrow.invoice/1",
        "invoice_id": invoice_id,
        "destination": destination,
        "amount_xlm": stroops_to_xlm(xlm_to_stroops(amount_xlm)),
        "amount_stroops": xlm_to_stroops(amount_xlm),
        "asset": "XLM",
        "network": "testnet",
        "description": description,
        "created_at": created,
        "expires_at": created + int(ttl_seconds),
        "status": "created",
    }
    invoice["memo"] = memo_for(invoice)
    invoice["binding_hash"] = binding_hash(
        invoice_id, destination, invoice["amount_stroops"], invoice["expires_at"]
    )
    return invoice


def validate_invoice(invoice: dict) -> dict:
    """Recompute every derived field; raise ValueError if tampered."""
    for field in ("invoice_id", "destination", "amount_stroops", "expires_at"):
        if field not in invoice:
            raise ValueError(f"invoice missing {field}")
    if not is_valid(invoice["destination"], "G"):
        raise ValueError("invoice destination is not a valid G... address")
    if invoice.get("memo") != memo_for(invoice):
        raise ValueError("invoice memo does not match its binding hash (tampered?)")
    if invoice.get("amount_xlm") is not None:
        if xlm_to_stroops(invoice["amount_xlm"]) != invoice["amount_stroops"]:
            raise ValueError("invoice amount_xlm and amount_stroops disagree")
    return invoice


def save_invoice(invoice: dict, path: str):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(invoice, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def load_invoice(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return validate_invoice(json.load(fh))
