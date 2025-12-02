from app.crypto.primitives import random_bytes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

def encrypt_message(message_key : bytes, plaintext : bytes, associated_data : bytes ) -> bytes :
    """
    Encrypt message using AES-256-GCM
    Args:
    message_key : 32-byte message_key
    plaintext : plaintext message to be encrypt_message
    assocatied_data: data used for authentication during encryption
    """
    # Validates message_key
    if len(message_key) != 32:
        raise ValueError("Message key has to be 32 bytes")
    # Creates a nonce that is a random 12 bytes
    nonce = random_bytes(12)
    # Constructs a cipher for the encrytion
    cipher = Cipher(
        algorithms.AES(message_key),
        modes.GCM(nonce),
        backend = default_backend()
    )
    encryptor = cipher.encryptor()
    encryptor.authenticate_additional_data(associated_data)
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag
    return nonce + ciphertext + tag

def decrypt_message(message_key: bytes, ciphertext_with_nonce: bytes, 
                   associated_data: bytes) -> bytes:
    """
    Decrypt message using AES-256-GCM
    
    Args:
        message_key: 32-byte decryption key
        ciphertext_with_nonce: nonce || ciphertext || tag
        associated_data: Same data used during encryption
        
    Returns:
        Decrypted plaintext bytes
        
    Raises:
        ValueError: If inputs are invalid
        Exception: If decryption/authentication fails
    """
    # Validate message key
    if len(message_key) != 32:
        raise ValueError("Message key must be 32 bytes")
    
    # Validate minimum length
    if len(ciphertext_with_nonce) < 28:
        raise ValueError("Ciphertext must be at least 28 bytes")
    
    # Extract components
    nonce = ciphertext_with_nonce[:12]        # First 12 bytes
    tag = ciphertext_with_nonce[-16:]         # Last 16 bytes
    ciphertext = ciphertext_with_nonce[12:-16]  # Middle part
    
    # Create cipher with nonce and tag
    cipher = Cipher(
        algorithms.AES(message_key),
        modes.GCM(nonce, tag),  # Both nonce and tag!
        backend=default_backend()
    )
    
    # Create decryptor
    decryptor = cipher.decryptor()
    
    # Add associated data for authentication
    decryptor.authenticate_additional_data(associated_data)
    
    # Decrypt and verify
    try:
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return plaintext
    except Exception as e:
        raise Exception(f"Decryption failed: {e}")       
