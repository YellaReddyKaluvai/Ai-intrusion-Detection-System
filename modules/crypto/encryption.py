from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding, dh
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import secrets
import base64

class AESEncryption:
    """AES-256-GCM Encryption"""
    
    @staticmethod
    def encrypt(plaintext, password):
        """Encrypt plaintext using AES-256-GCM with password"""
        try:
            # Generate salt and derive key from password
            salt = secrets.token_bytes(16)
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode('utf-8'))
            
            # Generate nonce
            nonce = secrets.token_bytes(12)
            
            # Encrypt
            aesgcm = AESGCM(key)
            ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
            
            # Combine salt, nonce, and ciphertext
            result = base64.b64encode(salt + nonce + ciphertext).decode('utf-8')
            
            return {
                'success': True,
                'encrypted': result
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def decrypt(encrypted_data, password):
        """Decrypt AES-256-GCM encrypted data"""
        try:
            # Decode and extract components
            data = base64.b64decode(encrypted_data)
            salt = data[:16]
            nonce = data[16:28]
            ciphertext = data[28:]
            
            # Derive key from password
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode('utf-8'))
            
            # Decrypt
            aesgcm = AESGCM(key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            
            return {
                'success': True,
                'decrypted': plaintext.decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}

class RSAEncryption:
    """RSA-2048 Asymmetric Encryption"""
    
    @staticmethod
    def generate_key_pair():
        """Generate RSA-2048 key pair"""
        try:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            public_key = private_key.public_key()
            
            # Serialize to PEM format
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ).decode('utf-8')
            
            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
            
            return {
                'success': True,
                'publicKey': public_pem,
                'privateKey': private_pem
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def encrypt(plaintext, public_key_pem):
        """Encrypt with RSA public key"""
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8'),
                backend=default_backend()
            )
            
            ciphertext = public_key.encrypt(
                plaintext.encode('utf-8'),
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return {
                'success': True,
                'encrypted': base64.b64encode(ciphertext).decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def decrypt(encrypted_data, private_key_pem):
        """Decrypt with RSA private key"""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )
            
            ciphertext = base64.b64decode(encrypted_data)
            plaintext = private_key.decrypt(
                ciphertext,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return {
                'success': True,
                'decrypted': plaintext.decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}

class HybridEncryption:
    """Hybrid Encryption (RSA + AES)"""
    
    @staticmethod
    def encrypt(plaintext, public_key_pem):
        """Encrypt using hybrid encryption"""
        try:
            # Generate random AES key
            aes_key = secrets.token_bytes(32)
            
            # Encrypt data with AES
            nonce = secrets.token_bytes(12)
            aesgcm = AESGCM(aes_key)
            encrypted_data = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
            
            # Encrypt AES key with RSA
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8'),
                backend=default_backend()
            )
            
            encrypted_key = public_key.encrypt(
                aes_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return {
                'success': True,
                'encryptedData': base64.b64encode(nonce + encrypted_data).decode('utf-8'),
                'encryptedKey': base64.b64encode(encrypted_key).decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def decrypt(encrypted_data, encrypted_key, private_key_pem):
        """Decrypt using hybrid encryption"""
        try:
            # Decrypt AES key with RSA
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )
            
            aes_key = private_key.decrypt(
                base64.b64decode(encrypted_key),
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Decrypt data with AES
            data = base64.b64decode(encrypted_data)
            nonce = data[:12]
            ciphertext = data[12:]
            
            aesgcm = AESGCM(aes_key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            
            return {
                'success': True,
                'decrypted': plaintext.decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}

class DiffieHellman:
    """Diffie-Hellman Key Exchange"""
    
    @staticmethod
    def generate_parameters():
        """Generate DH parameters"""
        try:
            parameters = dh.generate_parameters(
                generator=2,
                key_size=2048,
                backend=default_backend()
            )
            
            pem = parameters.parameter_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.ParameterFormat.PKCS3
            )
            
            return {
                'success': True,
                'parameters': pem.decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def generate_key_pair(parameters_pem):
        """Generate DH key pair from parameters"""
        try:
            parameters = serialization.load_pem_parameters(
                parameters_pem.encode('utf-8'),
                backend=default_backend()
            )
            
            private_key = parameters.generate_private_key()
            public_key = private_key.public_key()
            
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ).decode('utf-8')
            
            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
            
            return {
                'success': True,
                'publicKey': public_pem,
                'privateKey': private_pem
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def compute_shared_secret(private_key_pem, peer_public_key_pem):
        """Compute shared secret"""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )
            
            peer_public_key = serialization.load_pem_public_key(
                peer_public_key_pem.encode('utf-8'),
                backend=default_backend()
            )
            
            shared_secret = private_key.exchange(peer_public_key)
            
            return {
                'success': True,
                'sharedSecret': base64.b64encode(shared_secret).decode('utf-8')
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
