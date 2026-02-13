import bcrypt
import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from datetime import datetime
import base64

class PasswordHashing:
    """Bcrypt password hashing with salt"""
    
    @staticmethod
    def hash_password(password):
        """Hash password using bcrypt"""
        try:
            salt = bcrypt.gensalt(rounds=12)
            password_hash = bcrypt.hashpw(password.encode('utf-8'), salt)
            return {
                'success': True,
                'hash': password_hash.decode('utf-8')
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def verify_password(password, password_hash):
        """Verify password against hash"""
        try:
            is_valid = bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
            return {
                'success': True,
                'valid': is_valid
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}

class SHA256Hashing:
    """SHA-256 hashing with optional salt"""
    
    @staticmethod
    def hash(data, salt=''):
        """Generate SHA-256 hash"""
        try:
            combined = (data + salt).encode('utf-8')
            hash_obj = hashlib.sha256(combined)
            return {
                'success': True,
                'hash': hash_obj.hexdigest()
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def verify(data, hash_value, salt=''):
        """Verify data against hash"""
        try:
            result = SHA256Hashing.hash(data, salt)
            if result['success']:
                return {
                    'success': True,
                    'valid': result['hash'] == hash_value
                }
            return result
        except Exception as e:
            return {'success': False, 'message': str(e)}

class DigitalSignature:
    """RSA-based digital signatures"""
    
    @staticmethod
    def sign(data, private_key_pem):
        """Sign data with RSA private key"""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )
            
            # Create signature
            signature = private_key.sign(
                data.encode('utf-8'),
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            # Add timestamp
            timestamp = datetime.now().isoformat()
            
            return {
                'success': True,
                'signature': base64.b64encode(signature).decode('utf-8'),
                'timestamp': timestamp,
                'algorithm': 'RSA-SHA256'
            }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def verify(data, signature_b64, public_key_pem):
        """Verify signature with RSA public key"""
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8'),
                backend=default_backend()
            )
            
            signature = base64.b64decode(signature_b64)
            
            try:
                public_key.verify(
                    signature,
                    data.encode('utf-8'),
                    asym_padding.PSS(
                        mgf=asym_padding.MGF1(hashes.SHA256()),
                        salt_length=asym_padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                return {
                    'success': True,
                    'valid': True
                }
            except:
                return {
                    'success': True,
                    'valid': False
                }
        
        except Exception as e:
            return {'success': False, 'message': str(e)}

class HMACHashing:
    """HMAC generation and verification"""
    
    @staticmethod
    def generate(data, secret_key):
        """Generate HMAC"""
        try:
            hmac_obj = hmac.new(
                secret_key.encode('utf-8'),
                data.encode('utf-8'),
                hashlib.sha256
            )
            return {
                'success': True,
                'hmac': hmac_obj.hexdigest()
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def verify(data, hmac_value, secret_key):
        """Verify HMAC"""
        try:
            result = HMACHashing.generate(data, secret_key)
            if result['success']:
                # Timing-safe comparison
                is_valid = hmac.compare_digest(result['hmac'], hmac_value)
                return {
                    'success': True,
                    'valid': is_valid
                }
            return result
        except Exception as e:
            return {'success': False, 'message': str(e)}
