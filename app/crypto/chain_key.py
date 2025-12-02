from .primitives import *
class ChainKey:
    """Manages message key derivation within a chain"""
    def __init__(self, key: bytes, counter : int = 0):
        if len(key) != 32:
            raise ValueError("Chain key must be 32 bytes")
        self.key = key 
        self.counter = counter

    def next_chain_key(self):
        """Advance to the next chain key"""
        next_key = hmac_sha256(self.key, b'\x02')
        return ChainKey(next_key, self.counter + 1)

    def message_key(self):
        """Derive the message key to encrpt messages"""
        return hmac_sha256(self.key, b'\x01')
    
    def __repr__(self):
        """Nice string representation for debugging"""
        return f"ChainKey(counter={self.counter}, key={self.key.hex()[:16]}...)"





