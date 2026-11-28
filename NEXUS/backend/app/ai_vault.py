import hashlib
import hmac
import os
from pathlib import Path
from typing import Optional, Tuple

from cryptography.fernet import Fernet

from .config import VAULT_KEY_PATH

PBKDF2_ITERATIONS = 100_000


def _load_or_create_master_key() -> bytes:
    env_key = os.getenv("NEXUS_MASTER_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    key_path = Path(VAULT_KEY_PATH)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw = key_path.read_bytes().strip()
        if raw:
            return raw

    generated = Fernet.generate_key()
    key_path.write_bytes(generated)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return generated


def _get_fernet() -> Fernet:
    return Fernet(_load_or_create_master_key())


def encrypt_api_key(plaintext: str) -> str:
    if not plaintext:
        raise ValueError("API key must not be empty")
    token = _get_fernet().encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_api_key(ciphertext: str) -> str:
    if not ciphertext:
        raise ValueError("Encrypted key must not be empty")
    raw = _get_fernet().decrypt(ciphertext.encode("utf-8"))
    return raw.decode("utf-8")


def mask_api_key(plaintext: str) -> str:
    if len(plaintext) >= 10:
        return f"{plaintext[:4]}••••{plaintext[-3:]}"
    return "••••"


def hash_admin_pin(pin: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    if not pin:
        raise ValueError("Admin PIN must not be empty")
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return digest.hex(), salt.hex()


def verify_admin_pin(pin: str, stored_hash: str, stored_salt: str) -> bool:
    if not pin or not stored_hash or not stored_salt:
        return False
    computed_hash, _ = hash_admin_pin(pin, salt_hex=stored_salt)
    return hmac.compare_digest(computed_hash, stored_hash)
