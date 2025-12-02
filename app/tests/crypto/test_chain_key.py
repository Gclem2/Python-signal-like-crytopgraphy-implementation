import pytest 
from app.crypto.primitives import hmac_sha256
from app.crypto.chain_key import ChainKey

def test_chainkey_initialization():
    key = b'\x00' * 32
    ck = ChainKey(key)
    assert ck.key == key
    assert ck.counter == 0

def test_chainkey_invalid_length():
    with pytest.raises(ValueError):
        ChainKey(b'\x00' * 31)
    with pytest.raises(ValueError):
        ChainKey(b'\x00' * 33)

def test_next_chain_key():
    key = b'\x01' * 32
    ck = ChainKey(key)
    next_ck = ck.next_chain_key()
    
    expected_key = hmac_sha256(key, b'\x02')
    assert next_ck.key == expected_key
    assert next_ck.counter == ck.counter + 1

def test_message_key():
    key = b'\x02' * 32
    ck = ChainKey(key)
    expected_message_key = hmac_sha256(key, b'\x01')
    assert ck.message_key() == expected_message_key

def test_repr():
    key = b'\x03' * 32
    ck = ChainKey(key)
    repr_str = repr(ck)
    assert "ChainKey(counter=0," in repr_str
    assert ck.key.hex()[:16] in repr_str
