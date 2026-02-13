const express = require('express');
const router = express.Router();
const { authenticateToken } = require('./auth');
const { AESEncryption, RSAEncryption, HybridEncryption, DiffieHellmanKeyExchange } = require('../modules/crypto/encryption');
const { DigitalSignature, SHA256Hasher } = require('../modules/crypto/hashing');
const { Base64Encoder, QRCodeGenerator, HexEncoder } = require('../modules/encoding/encoder');

/**
 * AES Encryption
 */
router.post('/aes/encrypt', authenticateToken, (req, res) => {
    try {
        const { plaintext, password } = req.body;
        const aes = new AESEncryption();
        const result = aes.encrypt(plaintext, password);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'AES encryption failed' });
    }
});

router.post('/aes/decrypt', authenticateToken, (req, res) => {
    try {
        const { encrypted, password } = req.body;
        const aes = new AESEncryption();
        const result = aes.decrypt(encrypted, password);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'AES decryption failed' });
    }
});

/**
 * RSA Encryption
 */
router.get('/rsa/generate-keys', authenticateToken, (req, res) => {
    try {
        const rsa = new RSAEncryption();
        const result = rsa.generateKeyPair();
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'RSA key generation failed' });
    }
});

router.post('/rsa/encrypt', authenticateToken, (req, res) => {
    try {
        const { plaintext, publicKey } = req.body;
        const rsa = new RSAEncryption();
        const result = rsa.encrypt(plaintext, publicKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'RSA encryption failed' });
    }
});

router.post('/rsa/decrypt', authenticateToken, (req, res) => {
    try {
        const { encrypted, privateKey } = req.body;
        const rsa = new RSAEncryption();
        const result = rsa.decrypt(encrypted, privateKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'RSA decryption failed' });
    }
});

/**
 * Hybrid Encryption
 */
router.post('/hybrid/encrypt', authenticateToken, (req, res) => {
    try {
        const { plaintext, publicKey } = req.body;
        const hybrid = new HybridEncryption();
        const result = hybrid.encrypt(plaintext, publicKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Hybrid encryption failed' });
    }
});

router.post('/hybrid/decrypt', authenticateToken, (req, res) => {
    try {
        const { encryptedData, encryptedKey, privateKey } = req.body;
        const hybrid = new HybridEncryption();
        const result = hybrid.decrypt(encryptedData, encryptedKey, privateKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Hybrid decryption failed' });
    }
});

/**
 * Diffie-Hellman Key Exchange
 */
router.get('/dh/generate-keys', authenticateToken, (req, res) => {
    try {
        const dh = new DiffieHellmanKeyExchange();
        const result = dh.generateKeys();
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'DH key generation failed' });
    }
});

router.post('/dh/compute-secret', authenticateToken, (req, res) => {
    try {
        const { privateKey, otherPublicKey, prime, generator } = req.body;
        const dh = new DiffieHellmanKeyExchange();
        const result = dh.computeSecret(privateKey, otherPublicKey, prime, generator);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'DH secret computation failed' });
    }
});

/**
 * Digital Signatures
 */
router.post('/sign', authenticateToken, (req, res) => {
    try {
        const { data, privateKey } = req.body;
        const signer = new DigitalSignature();
        const result = signer.signWithTimestamp(data, privateKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Signing failed' });
    }
});

router.post('/verify-signature', authenticateToken, (req, res) => {
    try {
        const { data, signature, timestamp, publicKey } = req.body;
        const signer = new DigitalSignature();
        const result = signer.verifyWithTimestamp(data, signature, timestamp, publicKey);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Signature verification failed' });
    }
});

/**
 * Hashing
 */
router.post('/hash', authenticateToken, (req, res) => {
    try {
        const { data, useSalt } = req.body;
        const hasher = new SHA256Hasher();
        const result = useSalt ? hasher.hashWithSalt(data) : hasher.hash(data);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Hashing failed' });
    }
});

/**
 * Base64 Encoding
 */
router.post('/base64/encode', authenticateToken, (req, res) => {
    try {
        const { text } = req.body;
        const encoder = new Base64Encoder();
        const result = encoder.encode(text);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Base64 encoding failed' });
    }
});

router.post('/base64/decode', authenticateToken, (req, res) => {
    try {
        const { encoded } = req.body;
        const encoder = new Base64Encoder();
        const result = encoder.decode(encoded);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Base64 decoding failed' });
    }
});

/**
 * QR Code Generation
 */
router.post('/qr/generate', authenticateToken, async (req, res) => {
    try {
        const { data, options } = req.body;
        const qrGenerator = new QRCodeGenerator();
        const result = await qrGenerator.generateDataURL(data, options);
        res.json(result);
    } catch (error) {
        res.status(500).json({ success: false, message: 'QR code generation failed' });
    }
});

module.exports = router;
