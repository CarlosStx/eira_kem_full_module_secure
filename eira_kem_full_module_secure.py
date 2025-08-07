# eira_kem_full_module.py
# Dependencies: cryptography, pycryptodome
# In Colab, run: !pip -q install cryptography pycryptodome

import os, numpy as np
from Crypto.Cipher import AES
from Crypto.Hash import SHA3_512, SHA256
from Crypto.Protocol.KDF import HKDF
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

# -------------------------
# Labels / Utils
# -------------------------
def eira_label(eira_deg: int) -> bytes:
    """Explicit protocol label to domain-separate EIRA-KEM and encode parameters."""
    return f"EIRA-KEM-v2|deg={eira_deg}".encode()

def eira_fingerprint(n: int, seed: bytes) -> bytes:
    """Compact deterministic EIRA fingerprint used in HKDF and AAD."""
    rows = []
    for i in range(n):
        h = SHA3_512.new(seed + i.to_bytes(2, 'big')).digest()
        rows.append(h[:n])
    mat = b"".join(rows)
    return SHA3_512.new(mat).digest()[:32]

# -------------------------
# Keypair X25519
# -------------------------
def kem_generate_keypair():
    sk = x25519.X25519PrivateKey.generate()
    pk = sk.public_key()
    sk_bytes = sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    pk_bytes = pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return pk_bytes, sk_bytes

# -------------------------
# Encapsulate (pk pública)
# -------------------------
def kem_encapsulate(pk_bytes: bytes, eira_deg: int = 64):
    """Encapsulate to receiver public key. Returns (capsule:dict, K:bytes[32])."""
    eph_sk = x25519.X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key()
    eph_pk_bytes = eph_pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    shared = eph_sk.exchange(x25519.X25519PublicKey.from_public_bytes(pk_bytes))

    # Nonce used by AEAD and to bind deterministic EIRA seed
    nonce = os.urandom(12)

    # Deterministic EIRA mix and explicit label
    eira_seed = SHA3_512.new(pk_bytes + eph_pk_bytes + nonce).digest()[:32]
    eira_fp   = eira_fingerprint(n=eira_deg, seed=eira_seed)
    label     = eira_label(eira_deg)

    # KEK for r-encryption (salt binds pk||eph_pk)
    salt = SHA3_512.new(pk_bytes + eph_pk_bytes).digest()
    KEK  = HKDF(master=shared, key_len=32, salt=salt, hashmod=SHA256, context=label + eira_fp)

    # AAD authenticates label, pk, eph_pk and EIRA fingerprint
    aad = SHA3_512.new(label + pk_bytes + eph_pk_bytes + eira_fp).digest()

    r = os.urandom(32)
    aead = AES.new(KEK, AES.MODE_GCM, nonce=nonce)
    aead.update(aad)
    ct_r, tag = aead.encrypt_and_digest(r)

    # Final session key
    K = HKDF(master=shared + r, key_len=32, salt=eira_fp, hashmod=SHA256, context=label)

    capsule = {
        "eph_pk": eph_pk_bytes,
        "nonce":  nonce,
        "ct_r":   ct_r,
        "tag":    tag,
        "eira_deg": eira_deg
    }
    return capsule, K

# -------------------------
# Decapsulate (sk privada + pk pública propia)
# -------------------------
def kem_decapsulate(sk_bytes: bytes, capsule: dict, pk_bytes: bytes):
    """Decapsulate capsule using receiver's private key and its public key bytes."""
    sk = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
    eph_pk_bytes = capsule["eph_pk"]
    eph_pk = x25519.X25519PublicKey.from_public_bytes(eph_pk_bytes)
    nonce = capsule["nonce"]
    eira_deg = int(capsule["eira_deg"])

    shared = sk.exchange(eph_pk)

    eira_seed = SHA3_512.new(pk_bytes + eph_pk_bytes + nonce).digest()[:32]
    eira_fp   = eira_fingerprint(n=eira_deg, seed=eira_seed)
    label     = eira_label(eira_deg)

    salt = SHA3_512.new(pk_bytes + eph_pk_bytes).digest()
    KEK  = HKDF(master=shared, key_len=32, salt=salt, hashmod=SHA256, context=label + eira_fp)
    aad  = SHA3_512.new(label + pk_bytes + eph_pk_bytes + eira_fp).digest()

    aead = AES.new(KEK, AES.MODE_GCM, nonce=nonce)
    aead.update(aad)
    r = aead.decrypt_and_verify(capsule["ct_r"], capsule["tag"])

    K = HKDF(master=shared + r, key_len=32, salt=eira_fp, hashmod=SHA256, context=label)
    return K
