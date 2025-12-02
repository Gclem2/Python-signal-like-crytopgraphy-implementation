from app.crypto.primitives import *
import pytest
def test_dh_exchange():
    """Test Diffie-Hellman key exchange"""
    alice_pub, alice_priv = generate_dh_keypair()
    bob_pub, bob_priv = generate_dh_keypair()

    # perform_dh(public_key, private_key)
    alice_shared = perform_dh(bob_pub, alice_priv)
    bob_shared = perform_dh(alice_pub, bob_priv)

    assert alice_shared == bob_shared
    assert len(alice_shared) == 32

def test_hmac():
    """Test HMAC hashing"""
    key = b"test_key_32_bytes_long_exactly!!"
    data = b"message to hash"
    
    hash1 = hmac_sha256(key, data)
    hash2 = hmac_sha256(key, data)
    
    assert hash1 == hash2  # Deterministic
    assert len(hash1) == 32  # 32 bytes

def test_kdf():
    """Test key derivation"""
    input_key = random_bytes(32)
    salt = random_bytes(32)
    
    derived = hkdf_derive(input_key, salt, b"test", length=64)
    
    assert len(derived) == 64
    assert derived != input_key  # Different from input

# Run: pytest tests/crypto/test_primitives.py -v
