"""Stellar StrKey encoding (G... accounts, S... secret seeds), stdlib only."""
import base64
import binascii

_VERSION = {"G": 6 << 3, "S": 18 << 3}


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def encode(kind: str, raw32: bytes) -> str:
    if kind not in _VERSION:
        raise ValueError(f"unsupported StrKey kind {kind!r}")
    if len(raw32) != 32:
        raise ValueError("StrKey payload must be 32 bytes")
    payload = bytes([_VERSION[kind]]) + raw32
    full = payload + _crc16_xmodem(payload).to_bytes(2, "little")
    return base64.b32encode(full).decode("ascii").rstrip("=")


def decode(text: str, expected_kind: str = None) -> bytes:
    """Return the 32 raw bytes; raise ValueError on any format/checksum error."""
    if not isinstance(text, str):
        raise ValueError("StrKey must be a string")
    t = text.strip().upper()
    if len(t) != 56:
        raise ValueError("StrKey must be 56 characters")
    try:
        full = base64.b32decode(t + "=" * ((8 - len(t) % 8) % 8))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("StrKey is not valid base32") from exc
    if len(full) != 35:
        raise ValueError("StrKey decoded length must be 35 bytes")
    payload, checksum = full[:33], full[33:]
    if _crc16_xmodem(payload).to_bytes(2, "little") != checksum:
        raise ValueError("StrKey checksum mismatch")
    kind = None
    for k, v in _VERSION.items():
        if payload[0] == v:
            kind = k
    if kind is None:
        raise ValueError("unsupported StrKey version byte")
    if expected_kind and kind != expected_kind:
        raise ValueError(f"expected a {expected_kind}... key, got {kind}...")
    return payload[1:]


def is_valid(text: str, kind: str = None) -> bool:
    try:
        decode(text, kind)
        return True
    except ValueError:
        return False
