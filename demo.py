"""Local AES-256-GCM demonstration. Reads one small file, never overwrites a file."""
import argparse
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import kdbi as k


def save(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                          getattr(os, 'O_BINARY', 0), 0o600), 'wb') as out:
        out.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "seal", "open"])
    parser.add_argument("vault", type=Path)
    parser.add_argument("source", type=Path, nargs="?")
    parser.add_argument("target", type=Path, nargs="?")
    parser.add_argument("--id")
    parser.add_argument("--generation", type=int, default=1)
    args = parser.parse_args()
    v = args.vault
    if args.action == "init":
        v.mkdir(mode=0o700)
        key = k.MLKEM768PrivateKey.generate()
        save(v/"private.der", key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        save(v/"public.bin", key.public_key().public_bytes_raw())
        save(v/"aes.bin", k.token_bytes(32))
        for r, key in zip("ABC", k.new_roles()):
            save(v/r, key)
        return
    if not (args.id and args.source and args.target and 0 <= args.generation < 2**64):
        parser.error("Provide source, target, --id and a valid generation")
    public = k.MLKEM768PublicKey.from_public_bytes((v/"public.bin").read_bytes())
    ctx = k.context(public, "AES-256-GCM", args.id, args.generation)
    roles = tuple((v/r).read_bytes() for r in "ABC")
    aes = AESGCM((v/"aes.bin").read_bytes())
    with args.source.open('rb') as f:
        data = f.read(2*k.LIMIT + k.FIXED + 17)
    if args.action == "seal":
        if len(data) > k.LIMIT - 28:
            parser.error("Plaintext exceeds 1,048,548 bytes")
        iv = k.token_bytes(12)
        base = iv + aes.encrypt(iv, data, ctx)
        result = k.wrap(base, public, roles, ctx)
    else:
        private = ser.load_der_private_key((v/"private.der").read_bytes(), None)
        base = k.unwrap(data, private, roles, ctx)
        result = aes.decrypt(base[:12], base[12:], ctx)
    save(args.target, result)


if __name__ == "__main__":
    try:
        main()
    except (InvalidTag, ValueError, OSError) as exc:
        raise SystemExit("Operation failed. Check files, keys and context.") from exc

