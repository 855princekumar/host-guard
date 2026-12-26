"""Ed25519 signatures (RFC 8032), standard library only, for host-guard's node guard (0.8).

The hub signs quarantine and release actions with its private key; nodes verify them with
the hub's public key, which travels with the node app (public, so a taken-over EdgeShell that
carries the app cannot forge an action). Each node signs its reports with a key it makes
itself on first start. Straight from RFC 8032 section 5.1 (extended coordinates); checked
against the RFC's test vectors (guard/tests/test_nodes.py). Not constant-time: it signs only
on the hub (rarely, by an admin) and on a node (its own reports); verification is public.

The same file ships in the node app (node/ed25519.py, kept identical by a test). Python 3.7+.
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b):
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(pt):
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _secret_expand(seed):
    if len(seed) != 32:
        raise ValueError('an Ed25519 private key is 32 bytes')
    h = _sha512(seed)
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed):
    """The 32-byte public key of a 32-byte private key (seed)."""
    a, _ = _secret_expand(seed)
    return _compress(_mul(a, G))


def sign(seed, msg):
    """A 64-byte signature of msg."""
    a, prefix = _secret_expand(seed)
    pub = _compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), 'little') % L
    rs = _compress(_mul(r, G))
    h = int.from_bytes(_sha512(rs + pub + msg), 'little') % L
    s = (r + h * a) % L
    return rs + int.to_bytes(s, 32, 'little')


def verify(pub, msg, sig):
    """True only for a valid signature of msg by pub. Never raises on malformed input."""
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        a = _decompress(pub)
        if a is None or _equal(_mul(8, a), (0, 1, 1, 0)):      # a small-order key verifies anything: refused
            return False
        r = _decompress(sig[:32])
        if r is None:
            return False
        s = int.from_bytes(sig[32:], 'little')
        if s >= L:
            return False
        h = int.from_bytes(_sha512(sig[:32] + pub + msg), 'little') % L
        return _equal(_mul(s, G), _add(r, _mul(h, a)))
    except (TypeError, ValueError):
        return False
