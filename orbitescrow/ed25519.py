"""Pure-Python Ed25519 (RFC 8032) signing/verification, stdlib only.

Implemented with extended twisted-Edwards coordinates so a signature takes
milliseconds instead of the seconds the naive affine reference needs.
Validated against the RFC 8032 test vectors in tests/.
"""
import hashlib

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
# Base point in extended coordinates (X, Y, Z, T) with x=X/Z, y=Y/Z, T=XY/Z.
_B = (_BX, _BY, 1, (_BX * _BY) % _Q)
_IDENTITY = (0, 1, 1, 0)


def _add(P, R):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = R
    A = ((Y1 - X1) * (Y2 - X2)) % _Q
    B = ((Y1 + X1) * (Y2 + X2)) % _Q
    C = (2 * _D * T1 * T2) % _Q
    Dd = (2 * Z1 * Z2) % _Q
    E = (B - A) % _Q
    F = (Dd - C) % _Q
    G = (Dd + C) % _Q
    H = (B + A) % _Q
    return ((E * F) % _Q, (G * H) % _Q, (F * G) % _Q, (E * H) % _Q)


def _double(P):
    X1, Y1, Z1, _ = P
    A = (X1 * X1) % _Q
    B = (Y1 * Y1) % _Q
    C = (2 * Z1 * Z1) % _Q
    Dd = (-A) % _Q
    E = ((X1 + Y1) ** 2 - A - B) % _Q
    G = (Dd + B) % _Q
    F = (G - C) % _Q
    H = (Dd - B) % _Q
    return ((E * F) % _Q, (G * H) % _Q, (F * G) % _Q, (E * H) % _Q)


def _scalarmult(P, e):
    if e == 0:
        return _IDENTITY
    Q = _scalarmult(P, e // 2)
    Q = _double(Q)
    if e & 1:
        Q = _add(Q, P)
    return Q


def _encode_point(P):
    X, Y, Z, _ = P
    inv_z = pow(Z, _Q - 2, _Q)
    x = (X * inv_z) % _Q
    y = (Y * inv_z) % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s):
    if len(s) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("invalid point encoding")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def _clamp(h32):
    a = int.from_bytes(h32, "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    a = _clamp(hashlib.sha512(seed).digest()[:32])
    return _encode_point(_scalarmult(_B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h[:32])
    pub = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _L
    R = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + message).digest(), "little")
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    if len(pub) != 32 or len(signature) != 64:
        return False
    try:
        R_point = _decode_point(signature[:32])
        A_point = _decode_point(pub)
    except ValueError:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + pub + message).digest(), "little"
    )
    left = _scalarmult(_B, S)
    right = _add(R_point, _scalarmult(A_point, k))
    return _encode_point(left) == _encode_point(right)
