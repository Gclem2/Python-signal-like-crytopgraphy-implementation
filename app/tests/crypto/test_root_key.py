import pytest
from app.crypto.root_key import RootKey
from app.crypto.chain_key import ChainKey
from app.crypto.primitives import random_bytes

def test_root_key_creation():
    """Test RootKey initialization"""
    key = random_bytes(32)
    root = RootKey(key)
    assert root.key == key

def test_root_key_rejects_wrong_size():
    """Test RootKey rejects non-32-byte keys"""
    with pytest.raises(ValueError, match="32 bytes"):
        RootKey(random_bytes(16))

def test_ratchet_returns_both():
    """Test ratchet returns RootKey and ChainKey"""
    root = RootKey(random_bytes(32))
    dh_output = random_bytes(32)
    
    new_root, new_chain = root.ratchet(dh_output)
    
    assert isinstance(new_root, RootKey)
    assert isinstance(new_chain, ChainKey)
    assert new_chain.counter == 0

def test_ratchet_changes_key():
    """Test ratchet produces different root key"""
    root = RootKey(random_bytes(32))
    dh_output = random_bytes(32)
    
    new_root, _ = root.ratchet(dh_output)
    
    assert new_root.key != root.key
    assert len(new_root.key) == 32

def test_ratchet_deterministic():
    """Test same inputs produce same outputs"""
    key = random_bytes(32)
    dh_output = random_bytes(32)
    
    root1 = RootKey(key)
    root2 = RootKey(key)
    
    new_root1, new_chain1 = root1.ratchet(dh_output)
    new_root2, new_chain2 = root2.ratchet(dh_output)
    
    assert new_root1.key == new_root2.key
    assert new_chain1.key == new_chain2.key

def test_ratchet_rejects_wrong_dh_size():
    """Test ratchet rejects invalid DH output"""
    root = RootKey(random_bytes(32))
    
    with pytest.raises(ValueError, match="DH output"):
        root.ratchet(random_bytes(16))
