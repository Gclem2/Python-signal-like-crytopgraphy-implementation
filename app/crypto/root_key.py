from .primitives import hkdf_derive
from .chain_key import ChainKey

class RootKey:
    """Manages DH ratchet root key evolution"""
    
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("Root key must be 32 bytes")
        self.key = key
    
    def ratchet(self, dh_output: bytes) -> tuple['RootKey', ChainKey]:
        """
        Perform DH ratchet step
        
        Args:
            dh_output: 32-byte output from DH key exchange
            
        Returns:
            Tuple of (new_root_key, new_chain_key)
        """
        if len(dh_output) != 32:
            raise ValueError("DH output must be 32 bytes")
        
        # Derive 64 bytes: 32 for root key + 32 for chain key
        derived_bytes = hkdf_derive(
            input_key=dh_output,
            salt=self.key,
            info=b"Hush Double Ratchet",
            length=64
        )
        
        # Split into root key and chain key
        root_key_bytes = derived_bytes[:32]
        chain_key_bytes = derived_bytes[32:64]
        
        # Create new objects
        new_root_key = RootKey(root_key_bytes)
        new_chain_key = ChainKey(chain_key_bytes, counter=0)
        
        return (new_root_key, new_chain_key)
    
    def __repr__(self):
        """String representation for debugging"""
        return f"RootKey(key={self.key.hex()[:16]}...)"
