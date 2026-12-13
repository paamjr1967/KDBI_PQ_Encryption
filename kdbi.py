"""KDBI-PQ v3 research implementation for complete ciphertext objects."""
import hashlib
import hmac
import struct
from secrets import token_bytes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

HEADER = struct.Struct(">6s16sQQ32s")
MAGIC = b"KDBI\x03\x03"
LIMIT = 1 << 20
FIXED = 1190
LABEL = b"KDBI3 envelope"


class BudgetError(ValueError):
    pass


def check_roles(roles):
    if len(roles) != 3 or len(set(roles)) != 3 or any(
            len(k) != 32 or not any(k[:16]) for k in roles):
        raise ValueError("Three distinct role keys required")


def new_roles():
    while True:
        roles = tuple(token_bytes(32) for _ in range(3))
        try:
            check_roles(roles)
            return roles
        except ValueError:
            continue


def digest(data):
    return hashlib.sha256(data).digest()


def context(public, suite, identity, generation, index=0, count=1):
    if not suite or not identity or not 0 <= index < count:
        raise ValueError("Bad context")
    fields = [suite.encode(), digest(public.public_bytes_raw()), identity.encode()]
    fields.extend(x.to_bytes(8, "big") for x in (generation, index, count))
    return digest(b"KDBI3 context" + b"".join(len(f).to_bytes(4, "big") + f for f in fields))


def digits(seed, role, budget):
    zeros = 0
    for j in range(budget):
        block = hmac.digest(seed, b"KDBI3 digits " + role + j.to_bytes(8, "big"), "sha256")
        for x in block:
            if x >= 250:
                continue
            d = x % 10
            zeros = zeros + 1 if d == 0 else 0
            if zeros >= 128:
                raise BudgetError
            yield d
    raise BudgetError


def layout(n, schedule):
    while n:
        d = next(schedule)
        yield min(n, d), d <= n
        n -= min(n, d)


def insert(bits, schedule, random_bits):
    out = bytearray()
    pos = 0
    for width, dummy in layout(len(bits), schedule):
        out.extend(bits[pos:pos+width])
        pos += width
        if dummy:
            out.append(next(random_bits))
        if len(out) > 2 * len(bits) + 128:
            raise BudgetError
    return out


def extract(bits, n, schedule):
    out = bytearray()
    pos = 0
    for width, dummy in layout(n, schedule):
        out.extend(bits[pos:pos+width])
        pos += width + dummy
        if pos > len(bits):
            raise ValueError
    if pos != len(bits):
        raise ValueError
    return bytes(out)


def reverse(bits, schedule):
    pos = 0
    while pos < len(bits):
        d = next(schedule)
        bits[pos:pos+d] = bits[pos:pos+d][::-1]
        pos += d


def toggle(bits, schedule):
    pos = 0
    while pos < len(bits):
        d = next(schedule)
        pos += d
        if d and pos <= len(bits):
            bits[pos-1] ^= 1


def unpack(data):
    return ''.join(format(x, '08b') for x in data).encode()


def pack(bits):
    return bytes(int(bits[i:i+8].ljust(8, b'0'), 2) for i in range(0, len(bits), 8))


def random_bits():
    while True:
        yield from unpack(token_bytes(1024))


def stream(data, m, key):
    cipher = Cipher(algorithms.ChaCha20(key, bytes(16)), None)
    out = bytearray(cipher.encryptor().update(data))
    out[-1] &= 255 << (-m % 8)
    return bytes(out)


def keys(ss, roles, nonce, kem, n):
    check_roles(roles)
    def derive(label, material):
        return HKDF(hashes.SHA256(), 32, nonce, b"KDBI3 " + label + digest(kem)).derive(ss + material)
    def stages():
        schedules = [digits(derive(b"schedule " + r, k), r, 16 + n // 8)
                     for r, k in zip((b"A", b"B", b"C"), roles)]
        return (*schedules, derive(b"stream", b"".join(roles)))
    return derive(b"auth", b"".join(roles)), stages


def wrap(data, public, roles, ctx):
    if not 0 < len(data) <= LIMIT or len(ctx) != 32 or not isinstance(public, MLKEM768PublicKey):
        raise ValueError("Invalid object, key or context")
    n = len(data) * 8
    for _ in range(3):
        nonce = token_bytes(16)
        ss, kem = public.encapsulate()
        auth, stages = keys(ss, roles, nonce, kem, n)
        a, b, c, key = stages()
        try:
            bits = insert(unpack(data), a, random_bits())
            reverse(bits, b)
            toggle(bits, c)
        except BudgetError:
            continue
        m = len(bits)
        body = HEADER.pack(MAGIC, nonce, n, m, ctx) + kem + stream(pack(bits), m, key)
        return body + hmac.digest(auth, LABEL + body, "sha256")
    raise BudgetError("Schedule rejected")


def unwrap(blob, private, roles, ctx):
    try:
        if not FIXED < len(blob) <= FIXED + 2 * LIMIT + 16:
            raise ValueError
        magic, nonce, n, m, expected = HEADER.unpack_from(blob)
        if magic != MAGIC or not 0 < n <= 8 * LIMIT or n % 8 or not n <= m <= 2*n+128:
            raise ValueError
        if len(blob) != FIXED + (m+7)//8:
            raise ValueError
        kem = blob[70:1158]
        auth, stages = keys(private.decapsulate(kem), roles, nonce, kem, n)
        tag = hmac.digest(auth, LABEL + blob[:-32], "sha256")
        if not hmac.compare_digest(tag, blob[-32:]) or not hmac.compare_digest(ctx, expected):
            raise ValueError
        if blob[-33] & ((1 << (-m % 8)) - 1):
            raise ValueError
        a, b, c, key = stages()
        bits = bytearray(unpack(stream(blob[1158:-32], m, key))[:m])
        toggle(bits, c)
        reverse(bits, b)
        return pack(extract(bits, n, a))
    except (ValueError, struct.error):
        raise ValueError("Envelope rejected") from None


