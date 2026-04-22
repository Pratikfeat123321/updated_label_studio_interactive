import base64
import hashlib
import json
import os # Used for os.urandom, replacement for Crypto.Random.get_random_bytes

# --- Import the necessary modules from the cryptography library ---
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

# Your original constants
OAUTH_API_ENC_PWD='InteractiveAI@Feat2024'
OAUTH_API_ENC_SALT='FeatInteractiveAI@2024'

class CryptoHelper:
    @staticmethod
    def _derive_key(password: str, salt: str) -> bytes:
        # Key derivation is identical, using hashlib (standard Python)
        return hashlib.pbkdf2_hmac(
            'sha1', 
            password.encode('utf-8'),
            salt.encode('utf-8'),
            10000, 
            dklen=32 # Key length for AES-256
        )

    @staticmethod
    def encrypt(plain_text) -> str:
        key = CryptoHelper._derive_key(OAUTH_API_ENC_PWD, OAUTH_API_ENC_SALT)
        
        # 1. Prepare data and IV
        # Handle dict/list input by serializing to JSON, otherwise encode string
        if isinstance(plain_text, (dict, list)):
            data_to_encrypt = json.dumps(plain_text).encode('utf-8')
        elif isinstance(plain_text, str):
            data_to_encrypt = plain_text.encode('utf-8')
        else:
            data_to_encrypt = str(plain_text).encode('utf-8')
            
        # Replacement for Crypto.Random.get_random_bytes(16)
        iv = os.urandom(16) 

        # 2. Setup objects
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        
        # PKCS7 padding (128 is the block size in bits, which is 16 bytes for AES)
        padder = padding.PKCS7(algorithms.AES.block_size).padder()

        # 3. Encrypt and Pad
        padded_data = padder.update(data_to_encrypt) + padder.finalize()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # 4. Encode and return (IV + Ciphertext)
        return base64.b64encode(iv + ciphertext).decode('utf-8')

    @staticmethod
    def decrypt(cipher_text: str):
        key = CryptoHelper._derive_key(OAUTH_API_ENC_PWD, OAUTH_API_ENC_SALT)
        
        # 1. Decode and separate IV/Ciphertext
        full_cipher = base64.b64decode(cipher_text)
        iv = full_cipher[:16]
        ciphertext = full_cipher[16:]

        # 2. Setup objects
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        
        # Setup the unpadder
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()

        # 3. Decrypt and Unpad
        # Decrypt the ciphertext
        decrypted_padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Remove the padding (result is bytes)
        plain_text_bytes = unpadder.update(decrypted_padded_data) + unpadder.finalize()
        plain_text_str = plain_text_bytes.decode('utf-8')

        # 4. Attempt to deserialize JSON if the input was a dict/list
        try:
            return json.loads(plain_text_str)
        except json.JSONDecodeError:
            return plain_text_str