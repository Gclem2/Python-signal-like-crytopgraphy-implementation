import pytest
from app.crypto.message_header import MessageHeader
from app.crypto.primitives import random_bytes

def test_header_creation():
    """Test MessageHeader creation"""
    dh_key = random_bytes(32)
    header = MessageHeader(dh_key, 5, 10)
    
    assert header.dh_public_key == dh_key
    assert header.previous_chain_length == 5
    assert header.message_number == 10

def test_header_rejects_wrong_key_size():
    """Test header rejects non-32-byte DH keys"""
    with pytest.raises(ValueError, match="32 bytes"):
        MessageHeader(random_bytes(16), 0, 0)

def test_header_rejects_negative_counters():
    """Test header rejects negative values"""
    dh_key = random_bytes(32)
    
    with pytest.raises(ValueError, match="Previous chain length"):
        MessageHeader(dh_key, -1, 0)
    
    with pytest.raises(ValueError, match="Message number"):
        MessageHeader(dh_key, 0, -1)

def test_header_serialization():
    """Test header serialization produces 40 bytes"""
    dh_key = random_bytes(32)
    header = MessageHeader(dh_key, 3, 7)
    
    serialized = header.serialize()
    
    assert isinstance(serialized, bytes)
    assert len(serialized) == 40

def test_header_roundtrip():
    """Test serialize then deserialize gives same data"""
    dh_key = random_bytes(32)
    original = MessageHeader(dh_key, 100, 200)
    
    # Serialize
    serialized = original.serialize()
    
    # Deserialize
    restored = MessageHeader.deserialize(serialized)
    
    # Check all fields match
    assert restored.dh_public_key == original.dh_public_key
    assert restored.previous_chain_length == original.previous_chain_length
    assert restored.message_number == original.message_number

def test_deserialize_rejects_short_data():
    """Test deserialize rejects data less than 40 bytes"""
    with pytest.raises(ValueError, match="at least 40 bytes"):
        MessageHeader.deserialize(random_bytes(30))

def test_deserialize_accepts_extra_data():
    """Test deserialize works with extra trailing data"""
    dh_key = random_bytes(32)
    header = MessageHeader(dh_key, 5, 10)
    
    serialized = header.serialize() + b"extra data"  # 40+ bytes
    
    # Should still work (uses first 40 bytes)
    restored = MessageHeader.deserialize(serialized)
    assert restored.dh_public_key == dh_key

def test_header_repr():
    """Test __repr__ for debugging"""
    dh_key = random_bytes(32)
    header = MessageHeader(dh_key, 5, 10)
    
    repr_str = repr(header)
    
    assert "MessageHeader" in repr_str
    assert "prev_len=5" in repr_str
    assert "msg_num=10" in repr_str
    assert "..." in repr_str  # Truncated key
