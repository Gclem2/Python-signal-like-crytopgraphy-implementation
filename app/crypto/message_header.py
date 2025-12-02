import struct

class MessageHeader:
    """
    Header for encrypted messages containing ratchet metadata
    """
    
    def __init__(self, dh_public_key: bytes, previous_chain_length: int, message_number: int):
        # Validate DH public key
        if len(dh_public_key) != 32:
            raise ValueError("Diffie-Hellman public key must be 32 bytes")
        
        # Validate counters
        if previous_chain_length < 0:
            raise ValueError("Previous chain length must be >= 0")
        if message_number < 0:
            raise ValueError("Message number must be >= 0")
        
        # Store values
        self.dh_public_key = dh_public_key
        self.previous_chain_length = previous_chain_length
        self.message_number = message_number
    
    def serialize(self) -> bytes:
        """
        Serialize header to bytes for transmission
        
        Returns:
            40-byte header: dh_key (32) || prev_len (4) || msg_num (4)
        """
        dh_key_bytes = self.dh_public_key
        prev_length_bytes = struct.pack('>I', self.previous_chain_length)
        message_number_bytes = struct.pack('>I', self.message_number)
        
        header_bytes = dh_key_bytes + prev_length_bytes + message_number_bytes
        return header_bytes
    
    @classmethod
    def deserialize(cls, serialized_header: bytes) -> 'MessageHeader':
        """
        Deserialize header from bytes
        
        Args:
            serialized_header: At least 40 bytes of header data
            
        Returns:
            MessageHeader instance
        """
        if len(serialized_header) < 40:
            raise ValueError("Serialized header must be at least 40 bytes")
        
        # Extract components
        dh_key = serialized_header[0:32]
        prev_length_bytes = serialized_header[32:36]
        message_number_bytes = serialized_header[36:40]
        
        # Unpack integers
        prev_len = struct.unpack('>I', prev_length_bytes)[0]
        message_number = struct.unpack('>I', message_number_bytes)[0]
        
        return cls(dh_key, prev_len, message_number)
    
    def __repr__(self) -> str:
        """String representation for debugging"""
        return (f"MessageHeader("
                f"dh_key={self.dh_public_key.hex()[:16]}..., "
                f"prev_len={self.previous_chain_length}, "
                f"msg_num={self.message_number})")
