#!/usr/bin/env python3
"""
build_bundle.py - OTA bundle builder (backend/server side), two suites.

  --suite pq         ML-KEM-512 + ML-DSA-44 (default)
  --suite classical  ECDH P-256 (ephemeral) + ECDSA P-256

Wire format (all fields fixed-length per suite, except the ciphertext):

    [ kem_part : KEM_LEN bytes ]  pq: ML-KEM ciphertext (768)
                                  classical: ephemeral P-256 public key,
                                             uncompressed 04||X||Y (65)
    [ sig      : SIG_LEN bytes ]  pq: ML-DSA-44 signature (2420)
                                  classical: ECDSA r||s, raw, 32+32 (64)
    [ tag      : 16 bytes      ]  AES-GCM tag
    [ length   : 4 bytes LE    ]  ciphertext length
    [ ciphertext               ]

Both signatures cover SHA-256(plaintext firmware).
Key and IV come from HKDF-SHA256 over the per-bundle shared secret, using the
two info labels below (must match ota_task.c character for character).
The shared secret MUST be fresh per bundle: ML-KEM guarantees that by
construction; the classical suite guarantees it by using a NEW ephemeral
ECDH key for every bundle. Never reuse the ephemeral key.
"""

import argparse
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HKDF_INFO_KEY = b"esp32-pq-ota-aes-key-v1"
HKDF_INFO_IV = b"esp32-pq-ota-gcm-iv-v1"
GCM_IV_LEN = 12

SUITES = {
    "pq":        {"kem_len": 768, "sig_len": 2420, "device_pk_len": 800},
    "classical": {"kem_len": 65,  "sig_len": 64,   "device_pk_len": 65},
}


def hkdf32(shared_secret: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


def derive_aes_key(ss: bytes) -> bytes:
    return hkdf32(ss, HKDF_INFO_KEY)


def derive_iv(ss: bytes) -> bytes:
    return hkdf32(ss, HKDF_INFO_IV)[:GCM_IV_LEN]


def load_hex_key(arg: str) -> bytes:
    """Hex string, or path to a file holding it (tolerates 'NAME=<hex>' lines)."""
    if os.path.exists(arg):
        with open(arg, "r", encoding="utf-8-sig") as f:
            arg = f.read()
    arg = arg.split("=")[-1]
    arg = "".join(arg.split())
    try:
        return bytes.fromhex(arg)
    except ValueError:
        sys.exit("ERROR: device public key is not valid hex (check the filename "
                 "or a stray .txt extension).")


# ---------------------------------------------------------------- suites
def kem_pq(device_pk: bytes):
    import oqs  # lazy: the classical suite works without liboqs
    with oqs.KeyEncapsulation("ML-KEM-512") as kem:
        ct, ss = kem.encap_secret(device_pk)
    return ct, ss


def sign_pq(vendor_sk: bytes, digest: bytes) -> bytes:
    import oqs
    with oqs.Signature("ML-DSA-44", secret_key=vendor_sk) as s:
        return s.sign(digest)


def kem_classical(device_pk: bytes):
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), device_pk)
    eph = ec.generate_private_key(ec.SECP256R1())          # fresh per bundle
    ss = eph.exchange(ec.ECDH(), peer)                      # 32-byte X coordinate
    eph_pub = eph.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return eph_pub, ss


def sign_classical(vendor_sk: bytes, digest: bytes) -> bytes:
    """vendor_sk = raw 32-byte P-256 scalar. Signs the digest directly (prehashed)."""
    key = ec.derive_private_key(int.from_bytes(vendor_sk, "big"), ec.SECP256R1())
    der = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")     # fixed 64 bytes


def gen_classical_vendor_key(sk_path: str):
    key = ec.generate_private_key(ec.SECP256R1())
    sk = key.private_numbers().private_value.to_bytes(32, "big")
    pk = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    with open(sk_path, "wb") as f:
        f.write(sk)
    print(f"Wrote {sk_path} (32 bytes, KEEP SECRET, gitignore it)")
    print("Vendor public key for the device (65 bytes):")
    print(pk.hex())


def main():
    ap = argparse.ArgumentParser(description="Build a signed + encrypted OTA bundle")
    ap.add_argument("--suite", choices=SUITES, default="pq")
    ap.add_argument("--kem-pk-hex", help="Device public key (hex or file)")
    ap.add_argument("--vendor-sk", help="Vendor signing secret key file")
    ap.add_argument("--firmware", help="Payload to encrypt")
    ap.add_argument("--out", default="bundle.bin")
    ap.add_argument("--gen-vendor-key", metavar="SK_FILE",
                    help="classical suite only: generate a vendor ECDSA key and exit")
    args = ap.parse_args()

    if args.gen_vendor_key:
        gen_classical_vendor_key(args.gen_vendor_key)
        return
    for need in ("kem_pk_hex", "vendor_sk", "firmware"):
        if not getattr(args, need):
            ap.error(f"--{need.replace('_', '-')} is required")

    p = SUITES[args.suite]
    device_pk = load_hex_key(args.kem_pk_hex)
    if len(device_pk) != p["device_pk_len"]:
        sys.exit(f"ERROR: suite '{args.suite}' expects a {p['device_pk_len']}-byte "
                 f"device public key, got {len(device_pk)}. Wrong --suite?")

    vendor_sk = open(args.vendor_sk, "rb").read()
    plaintext = open(args.firmware, "rb").read()
    digest = hashlib.sha256(plaintext).digest()
    print(f"Suite:            {args.suite}")
    print(f"Firmware:         {args.firmware} ({len(plaintext)} bytes)")
    print(f"Firmware SHA-256: {digest.hex()}")

    kem, sign = (kem_pq, sign_pq) if args.suite == "pq" else (kem_classical, sign_classical)
    kem_part, shared_secret = kem(device_pk)
    assert len(kem_part) == p["kem_len"], len(kem_part)

    aes_key, iv = derive_aes_key(shared_secret), derive_iv(shared_secret)
    ct_and_tag = AESGCM(aes_key).encrypt(iv, plaintext, None)
    ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]

    sig = sign(vendor_sk, digest)
    assert len(sig) == p["sig_len"], len(sig)

    bundle = kem_part + sig + tag + struct.pack("<I", len(ciphertext)) + ciphertext
    with open(args.out, "wb") as f:
        f.write(bundle)
    print(f"\nWrote {args.out}: {len(bundle)} bytes")
    print(f"  kem_part={len(kem_part)} sig={len(sig)} tag={len(tag)} len=4 "
          f"ciphertext={len(ciphertext)}  overhead={len(bundle) - len(ciphertext)}")


if __name__ == "__main__":
    main()