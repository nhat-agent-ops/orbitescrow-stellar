"""Minimal Stellar XDR for a single native-XLM payment transaction.

Enough of the Stellar protocol to build, sign, hash and decode a payment
TransactionEnvelope with zero third-party dependencies, so an AI agent can
pay an invoice on Stellar testnet from any environment with Python 3.10+.

Reference layout (Stellar XDR):
  TransactionEnvelope = union switch (ENVELOPE_TYPE_TX=2) { Transaction; signatures }
  Transaction = sourceAccount(MuxedAccount) fee(u32) seqNum(i64)
                cond(Preconditions) memo(Memo) operations<> ext(i32)
  Signature base = sha256(network_passphrase) || u32(ENVELOPE_TYPE_TX) || tx XDR
  Tx hash = sha256(signature base); the signature signs the tx hash.
"""
import base64
import hashlib
import struct

from . import ed25519
from .strkey import decode as strkey_decode, encode as strkey_encode

TESTNET_PASSPHRASE = "Test SDF Network ; September 2015"
PUBLIC_PASSPHRASE = "Public Global Stellar Network ; September 2015"

ENVELOPE_TYPE_TX = 2
KEY_TYPE_ED25519 = 0
PRECOND_NONE = 0
MEMO_NONE = 0
MEMO_TEXT = 1
OP_PAYMENT = 1
ASSET_NATIVE = 0
STROOPS_PER_XLM = 10_000_000


def _u32(n):
    return struct.pack(">I", n)


def _i32(n):
    return struct.pack(">i", n)


def _i64(n):
    return struct.pack(">q", n)


def _xdr_string(data: bytes) -> bytes:
    pad = (4 - len(data) % 4) % 4
    return _u32(len(data)) + data + b"\x00" * pad


def _muxed_account(raw_pubkey: bytes) -> bytes:
    return _i32(KEY_TYPE_ED25519) + raw_pubkey


def build_payment_tx(source_pubkey: bytes, destination_pubkey: bytes,
                     amount_stroops: int, sequence: int, memo_text: str,
                     fee_stroops: int = 100) -> bytes:
    """Return the XDR bytes of a Transaction carrying one XLM payment."""
    if amount_stroops <= 0:
        raise ValueError("amount must be positive")
    memo = memo_text.encode("utf-8")
    if len(memo) > 28:
        raise ValueError("Stellar text memo is at most 28 bytes")
    operation = (
        _i32(0)                                   # no per-op source account
        + _i32(OP_PAYMENT)
        + _muxed_account(destination_pubkey)
        + _i32(ASSET_NATIVE)
        + _i64(amount_stroops)
    )
    return (
        _muxed_account(source_pubkey)
        + _u32(fee_stroops)
        + _i64(sequence)
        + _i32(PRECOND_NONE)
        + _i32(MEMO_TEXT)
        + _xdr_string(memo)
        + _u32(1)                                 # one operation
        + operation
        + _i32(0)                                 # ext
    )


def tx_hash(tx_xdr: bytes, network_passphrase: str = TESTNET_PASSPHRASE) -> bytes:
    base = hashlib.sha256(network_passphrase.encode()).digest()
    base += _u32(ENVELOPE_TYPE_TX) + tx_xdr
    return hashlib.sha256(base).digest()


def sign_envelope(tx_xdr: bytes, seed: bytes,
                  network_passphrase: str = TESTNET_PASSPHRASE):
    """Return (envelope_xdr_b64, tx_hash_hex) signed by the seed's key."""
    digest = tx_hash(tx_xdr, network_passphrase)
    pub = ed25519.public_key(seed)
    signature = ed25519.sign(seed, digest)
    decorated = pub[-4:] + _u32(len(signature)) + signature
    envelope = _i32(ENVELOPE_TYPE_TX) + tx_xdr + _u32(1) + decorated
    return base64.b64encode(envelope).decode("ascii"), digest.hex()


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n):
        chunk = self.data[self.pos:self.pos + n]
        if len(chunk) != n:
            raise ValueError("truncated XDR")
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def i32(self):
        return struct.unpack(">i", self.take(4))[0]

    def i64(self):
        return struct.unpack(">q", self.take(8))[0]

    def string(self):
        n = self.u32()
        raw = self.take(n)
        self.take((4 - n % 4) % 4)
        return raw

    def muxed(self):
        kind = self.i32()
        if kind != KEY_TYPE_ED25519:
            raise ValueError(f"unsupported muxed account type {kind}")
        return self.take(32)


def decode_payment_envelope(envelope_b64: str) -> dict:
    """Decode an envelope built by build_payment_tx/sign_envelope.

    Used for offline verification: an agent can prove exactly what it signed
    before (or without) submitting to Horizon.
    """
    r = _Reader(base64.b64decode(envelope_b64, validate=True))
    if r.i32() != ENVELOPE_TYPE_TX:
        raise ValueError("not a transaction envelope")
    tx_start = r.pos
    source = r.muxed()
    fee = r.u32()
    sequence = r.i64()
    if r.i32() != PRECOND_NONE:
        raise ValueError("unsupported preconditions")
    memo_kind = r.i32()
    memo = r.string().decode("utf-8") if memo_kind == MEMO_TEXT else None
    if memo_kind not in (MEMO_NONE, MEMO_TEXT):
        raise ValueError("unsupported memo type")
    op_count = r.u32()
    if op_count != 1:
        raise ValueError("expected exactly one operation")
    if r.i32() != 0:
        raise ValueError("per-operation source not supported")
    if r.i32() != OP_PAYMENT:
        raise ValueError("operation is not a payment")
    destination = r.muxed()
    if r.i32() != ASSET_NATIVE:
        raise ValueError("asset is not native XLM")
    amount = r.i64()
    if r.i32() != 0:
        raise ValueError("unsupported transaction ext")
    tx_xdr = r.data[tx_start:r.pos]
    sig_count = r.u32()
    signatures = []
    for _ in range(sig_count):
        hint = r.take(4)
        signatures.append({"hint": hint.hex(), "signature": r.string()})
    return {
        "source_account": strkey_encode("G", source),
        "source_pubkey": source,
        "fee_stroops": fee,
        "sequence": sequence,
        "memo": memo,
        "destination": strkey_encode("G", destination),
        "amount_stroops": amount,
        "tx_xdr": tx_xdr,
        "signatures": signatures,
    }


def verify_envelope_signature(decoded: dict,
                              network_passphrase: str = TESTNET_PASSPHRASE) -> bool:
    digest = tx_hash(decoded["tx_xdr"], network_passphrase)
    return any(
        ed25519.verify(decoded["source_pubkey"], digest, s["signature"])
        for s in decoded["signatures"]
    )


def account_raw(address: str) -> bytes:
    return strkey_decode(address, "G")


def seed_raw(secret: str) -> bytes:
    return strkey_decode(secret, "S")
