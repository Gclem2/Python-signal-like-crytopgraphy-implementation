from cryptography.hazmat.primitives.asymmetric import x25519
from app.crypto.chain_key import ChainKey
from app.crypto.primitives import generate_dh_keypair, perform_dh
from app.crypto.root_key import RootKey
from app.crypto.message_header import MessageHeader
from app.crypto.message_crypto import decrypt_message, encrypt_message

class DoubleRatchet:
    """
    Double Ratchet protocol implementation
    Provides forward secrecy and post-compromise security
    """
    
    def __init__(self, shared_secret: bytes):
        """
        Initialize Double Ratchet with shared secret from X3DH
        
        Args:
            shared_secret: 32-byte shared secret from key agreement
        """
        # Initialize root key
        self.root_key = RootKey(shared_secret)
        
        # Generate our DH keypair
        self.dh_private_key, self.dh_public_key = generate_dh_keypair()
        
        # Chain keys (None until first ratchet)
        self.sending_chain_key = None
        self.receiving_chain_key = None
        
        # Message counters
        self.send_counter = 0
        self.previous_send_counter = 0
        
        # Peer's public key (set later)
        self.peer_dh_public_key = None
    
    def set_peer_public_key(self, peer_public_key_bytes : bytes):
        """
        Set peer's initial DH public key
        
        Args:
            peer_public_key_bytes: 32-byte public key
        """
        
        if len(peer_public_key_bytes) != 32:
            raise ValueError("Peer public key must be 32 bytes")
        self.peer_dh_public_key = peer_public_key_bytes
    
    def encrypt(self, plaintext: bytes) -> dict:
        """
        Encrypt a message
        
        Args:
            plaintext: Message to encrypt
            
        Returns:
            Dictionary with 'header' and 'ciphertext'
        """
        # Create sending chain if it doesn't exist
        if self.sending_chain_key is None:
            if self.peer_dh_public_key is None:
                raise ValueError("Peer public key not set")
            # Turn peer key from bytes back into X25519PublicKey Object
            peer_key_obj = x25519.X25519PublicKey.from_public_bytes(self.peer_dh_public_key)
            # Perform DH exchange
            dh_output = perform_dh(peer_key_obj, self.dh_private_key)
            
            # Ratchet root key to get sending chain
            self.root_key, self.sending_chain_key = self.root_key.ratchet(dh_output)
        
        # Create message header
        message_header = MessageHeader(
            dh_public_key=self.dh_public_key.public_bytes_raw(),
            previous_chain_length=self.previous_send_counter,
            message_number=self.send_counter
        )
        message_header_bytes = message_header.serialize()
        
        # Derive message key
        message_key = self.sending_chain_key.message_key()
        
        # Encrypt message
        ciphertext = encrypt_message(
            message_key=message_key,
            plaintext=plaintext,
            associated_data=message_header_bytes
        )
        
        # Advance sending chain
        self.sending_chain_key = self.sending_chain_key.next_chain_key()
        self.send_counter += 1
        
        return {
            'header': message_header_bytes,
            'ciphertext': ciphertext
        }
    
    def decrypt(self, header_bytes: bytes, ciphertext: bytes) -> bytes:
        """
        Decrypt a received message
        
        Args:
            header_bytes: Serialized message header
            ciphertext: Encrypted message
            
        Returns:
            Decrypted plaintext
            
        Raises:
            Exception: If decryption/authentication fails
        """
        # Parse header
        header = MessageHeader.deserialize(header_bytes)
        peer_dh_public_key = header.dh_public_key
        
        # Check if DH ratchet is needed (new key from peer)
        if (self.receiving_chain_key is None or self.peer_dh_public_key is None or peer_dh_public_key != self.peer_dh_public_key):
        # Store new peer key
            self.peer_dh_public_key = peer_dh_public_key
            # Convert bytes to key object
            peer_key_obj = x25519.X25519PublicKey.from_public_bytes(self.peer_dh_public_key)
            # Perform DH ratchet (receiving direction)
            dh_output = perform_dh(peer_key_obj, self.dh_private_key)
            self.root_key, self.receiving_chain_key = self.root_key.ratchet(dh_output)

            # Save counters and reset for new sending chain
            self.previous_send_counter = self.send_counter
            self.send_counter = 0

            # Generate new DH keypair
            self.dh_private_key, self.dh_public_key = generate_dh_keypair()

            # Perform DH ratchet (sending direction)
            dh_output = perform_dh(peer_key_obj, self.dh_private_key)
            self.root_key, self.sending_chain_key = self.root_key.ratchet(dh_output)
            
            
        
        # Derive message key
        message_key = self.receiving_chain_key.message_key()
        
        # Decrypt message (raises exception if authentication fails)
        plaintext = decrypt_message(
            message_key=message_key,
            ciphertext_with_nonce=ciphertext,
            associated_data=header_bytes
        )
        
        # Advance receiving chain
        self.receiving_chain_key = self.receiving_chain_key.next_chain_key()
        
        return plaintext
    
    def get_public_key(self) -> bytes:
        """Get current DH public key as bytes"""
        return self.dh_public_key.public_bytes_raw()
