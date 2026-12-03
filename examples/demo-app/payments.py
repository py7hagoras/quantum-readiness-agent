"""A deliberately old-fashioned service used to demo qready. Do not copy this code."""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

# Long-term key used to encrypt card tokens for the vault (harvest-now-decrypt-later risk)
vault_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def seal(token: bytes) -> bytes:
    return vault_key.public_key().encrypt(
        token, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


def sign_receipt(data: bytes) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def legacy_fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
