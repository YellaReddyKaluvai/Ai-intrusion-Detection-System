from flask import Blueprint, request, jsonify
from modules.auth.authorization import authenticate_token
from modules.crypto.encryption import AESEncryption, RSAEncryption, HybridEncryption, DiffieHellman
from modules.crypto.hashing import PasswordHashing, SHA256Hashing, DigitalSignature, HMACHashing
from modules.encoding.encoder import Base64Encoder, QRCodeGenerator, HexEncoder

crypto_bp = Blueprint('crypto', __name__)

# AES Encryption Routes
@crypto_bp.route('/aes/encrypt', methods=['POST'])
@authenticate_token
def aes_encrypt():
    """Encrypt with AES-256-GCM"""
    try:
        data = request.get_json()
        plaintext = data.get('plaintext')
        password = data.get('password')
        
        if not plaintext or not password:
            return jsonify({'success': False, 'message': 'Plaintext and password required'}), 400
        
        result = AESEncryption.encrypt(plaintext, password)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/aes/decrypt', methods=['POST'])
@authenticate_token
def aes_decrypt():
    """Decrypt AES-256-GCM"""
    try:
        data = request.get_json()
        encrypted = data.get('encrypted')
        password = data.get('password')
        
        if not encrypted or not password:
            return jsonify({'success': False, 'message': 'Encrypted data and password required'}), 400
        
        result = AESEncryption.decrypt(encrypted, password)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# RSA Encryption Routes
@crypto_bp.route('/rsa/generate-keys', methods=['POST'])
@authenticate_token
def rsa_generate_keys():
    """Generate RSA key pair"""
    try:
        result = RSAEncryption.generate_key_pair()
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/rsa/encrypt', methods=['POST'])
@authenticate_token
def rsa_encrypt():
    """Encrypt with RSA public key"""
    try:
        data = request.get_json()
        plaintext = data.get('plaintext')
        public_key = data.get('publicKey')
        
        if not plaintext or not public_key:
            return jsonify({'success': False, 'message': 'Plaintext and public key required'}), 400
        
        result = RSAEncryption.encrypt(plaintext, public_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/rsa/decrypt', methods=['POST'])
@authenticate_token
def rsa_decrypt():
    """Decrypt with RSA private key"""
    try:
        data = request.get_json()
        encrypted = data.get('encrypted')
        private_key = data.get('privateKey')
        
        if not encrypted or not private_key:
            return jsonify({'success': False, 'message': 'Encrypted data and private key required'}), 400
        
        result = RSAEncryption.decrypt(encrypted, private_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# Hybrid Encryption Routes
@crypto_bp.route('/hybrid/encrypt', methods=['POST'])
@authenticate_token
def hybrid_encrypt():
    """Encrypt with hybrid encryption"""
    try:
        data = request.get_json()
        plaintext = data.get('plaintext')
        public_key = data.get('publicKey')
        
        if not plaintext or not public_key:
            return jsonify({'success': False, 'message': 'Plaintext and public key required'}), 400
        
        result = HybridEncryption.encrypt(plaintext, public_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/hybrid/decrypt', methods=['POST'])
@authenticate_token
def hybrid_decrypt():
    """Decrypt with hybrid encryption"""
    try:
        data = request.get_json()
        encrypted_data = data.get('encryptedData')
        encrypted_key = data.get('encryptedKey')
        private_key = data.get('privateKey')
        
        if not encrypted_data or not encrypted_key or not private_key:
            return jsonify({'success': False, 'message': 'All fields required'}), 400
        
        result = HybridEncryption.decrypt(encrypted_data, encrypted_key, private_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# Diffie-Hellman Routes
@crypto_bp.route('/dh/generate-parameters', methods=['POST'])
@authenticate_token
def dh_generate_parameters():
    """Generate DH parameters"""
    try:
        result = DiffieHellman.generate_parameters()
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/dh/generate-keys', methods=['POST'])
@authenticate_token
def dh_generate_keys():
    """Generate DH key pair"""
    try:
        data = request.get_json()
        parameters = data.get('parameters')
        
        if not parameters:
            return jsonify({'success': False, 'message': 'Parameters required'}), 400
        
        result = DiffieHellman.generate_key_pair(parameters)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/dh/compute-secret', methods=['POST'])
@authenticate_token
def dh_compute_secret():
    """Compute DH shared secret"""
    try:
        data = request.get_json()
        private_key = data.get('privateKey')
        peer_public_key = data.get('peerPublicKey')
        
        if not private_key or not peer_public_key:
            return jsonify({'success': False, 'message': 'Both keys required'}), 400
        
        result = DiffieHellman.compute_shared_secret(private_key, peer_public_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# Hashing Routes
@crypto_bp.route('/hash/sha256', methods=['POST'])
@authenticate_token
def sha256_hash():
    """Generate SHA-256 hash"""
    try:
        data = request.get_json()
        text = data.get('data')
        salt = data.get('salt', '')
        
        if not text:
            return jsonify({'success': False, 'message': 'Data required'}), 400
        
        result = SHA256Hashing.hash(text, salt)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# Digital Signature Routes
@crypto_bp.route('/signature/sign', methods=['POST'])
@authenticate_token
def sign_data():
    """Sign data with RSA private key"""
    try:
        data = request.get_json()
        text = data.get('data')
        private_key = data.get('privateKey')
        
        if not text or not private_key:
            return jsonify({'success': False, 'message': 'Data and private key required'}), 400
        
        result = DigitalSignature.sign(text, private_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/signature/verify', methods=['POST'])
@authenticate_token
def verify_signature():
    """Verify digital signature"""
    try:
        data = request.get_json()
        text = data.get('data')
        signature = data.get('signature')
        public_key = data.get('publicKey')
        
        if not text or not signature or not public_key:
            return jsonify({'success': False, 'message': 'All fields required'}), 400
        
        result = DigitalSignature.verify(text, signature, public_key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# HMAC Routes
@crypto_bp.route('/hmac/generate', methods=['POST'])
@authenticate_token
def generate_hmac():
    """Generate HMAC"""
    try:
        data = request.get_json()
        text = data.get('data')
        secret = data.get('secret')
        
        if not text or not secret:
            return jsonify({'success': False, 'message': 'Data and secret required'}), 400
        
        result = HMACHashing.generate(text, secret)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# Base64 Routes
@crypto_bp.route('/base64/encode', methods=['POST'])
@authenticate_token
def base64_encode():
    """Encode to Base64"""
    try:
        data = request.get_json()
        text = data.get('data')
        
        if not text:
            return jsonify({'success': False, 'message': 'Data required'}), 400
        
        result = Base64Encoder.encode(text)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@crypto_bp.route('/base64/decode', methods=['POST'])
@authenticate_token
def base64_decode():
    """Decode from Base64"""
    try:
        data = request.get_json()
        encoded = data.get('encoded')
        
        if not encoded:
            return jsonify({'success': False, 'message': 'Encoded data required'}), 400
        
        result = Base64Encoder.decode(encoded)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# QR Code Routes
@crypto_bp.route('/qr/generate', methods=['POST'])
@authenticate_token
def generate_qr():
    """Generate QR code"""
    try:
        data = request.get_json()
        text = data.get('data')
        size = data.get('size', 300)
        error_correction = data.get('errorCorrection', 'M')
        dark_color = data.get('darkColor', '#000000')
        light_color = data.get('lightColor', '#FFFFFF')
        
        if not text:
            return jsonify({'success': False, 'message': 'Data required'}), 400
        
        result = QRCodeGenerator.generate(text, size, error_correction, dark_color, light_color)
        return jsonify(result)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500
