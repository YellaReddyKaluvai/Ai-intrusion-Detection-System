const crypto = require('crypto');

/**
 * AES Encryption (Symmetric)
 */
class AESEncryption {
    constructor() {
        this.algorithm = 'aes-256-gcm';
        this.keyLength = 32; // 256 bits
        this.ivLength = 16;
        this.saltLength = 64;
        this.tagLength = 16;
    }

    /**
     * Derive key from password using PBKDF2
     */
    deriveKey(password, salt) {
        return crypto.pbkdf2Sync(password, salt, 100000, this.keyLength, 'sha256');
    }

    /**
     * Encrypt data with AES-256-GCM
     */
    encrypt(plaintext, password) {
        try {
            const salt = crypto.randomBytes(this.saltLength);
            const key = this.deriveKey(password, salt);
            const iv = crypto.randomBytes(this.ivLength);

            const cipher = crypto.createCipheriv(this.algorithm, key, iv);

            let encrypted = cipher.update(plaintext, 'utf8', 'hex');
            encrypted += cipher.final('hex');

            const authTag = cipher.getAuthTag();

            // Combine salt + iv + authTag + encrypted data
            const result = Buffer.concat([
                salt,
                iv,
                authTag,
                Buffer.from(encrypted, 'hex')
            ]).toString('base64');

            return {
                success: true,
                encrypted: result
            };
        } catch (error) {
            console.error('AES encryption error:', error);
            return { success: false, message: 'Encryption failed' };
        }
    }

    /**
     * Decrypt data with AES-256-GCM
     */
    decrypt(encryptedData, password) {
        try {
            const buffer = Buffer.from(encryptedData, 'base64');

            const salt = buffer.slice(0, this.saltLength);
            const iv = buffer.slice(this.saltLength, this.saltLength + this.ivLength);
            const authTag = buffer.slice(this.saltLength + this.ivLength, this.saltLength + this.ivLength + this.tagLength);
            const encrypted = buffer.slice(this.saltLength + this.ivLength + this.tagLength);

            const key = this.deriveKey(password, salt);

            const decipher = crypto.createDecipheriv(this.algorithm, key, iv);
            decipher.setAuthTag(authTag);

            let decrypted = decipher.update(encrypted, null, 'utf8');
            decrypted += decipher.final('utf8');

            return {
                success: true,
                decrypted: decrypted
            };
        } catch (error) {
            console.error('AES decryption error:', error);
            return { success: false, message: 'Decryption failed' };
        }
    }
}

/**
 * RSA Encryption (Asymmetric)
 */
class RSAEncryption {
    /**
     * Generate RSA key pair
     */
    generateKeyPair() {
        try {
            const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
                modulusLength: 2048,
                publicKeyEncoding: {
                    type: 'spki',
                    format: 'pem'
                },
                privateKeyEncoding: {
                    type: 'pkcs8',
                    format: 'pem'
                }
            });

            return {
                success: true,
                publicKey,
                privateKey
            };
        } catch (error) {
            console.error('RSA key generation error:', error);
            return { success: false, message: 'Key generation failed' };
        }
    }

    /**
     * Encrypt data with RSA public key
     */
    encrypt(plaintext, publicKey) {
        try {
            const encrypted = crypto.publicEncrypt(
                {
                    key: publicKey,
                    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                    oaepHash: 'sha256'
                },
                Buffer.from(plaintext, 'utf8')
            );

            return {
                success: true,
                encrypted: encrypted.toString('base64')
            };
        } catch (error) {
            console.error('RSA encryption error:', error);
            return { success: false, message: 'Encryption failed' };
        }
    }

    /**
     * Decrypt data with RSA private key
     */
    decrypt(encryptedData, privateKey) {
        try {
            const decrypted = crypto.privateDecrypt(
                {
                    key: privateKey,
                    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                    oaepHash: 'sha256'
                },
                Buffer.from(encryptedData, 'base64')
            );

            return {
                success: true,
                decrypted: decrypted.toString('utf8')
            };
        } catch (error) {
            console.error('RSA decryption error:', error);
            return { success: false, message: 'Decryption failed' };
        }
    }
}

/**
 * Hybrid Encryption (AES + RSA)
 */
class HybridEncryption {
    constructor() {
        this.aes = new AESEncryption();
        this.rsa = new RSAEncryption();
    }

    /**
     * Encrypt large data using hybrid approach
     */
    encrypt(plaintext, publicKey) {
        try {
            // Generate random AES key
            const aesKey = crypto.randomBytes(32).toString('base64');

            // Encrypt data with AES
            const aesResult = this.aes.encrypt(plaintext, aesKey);
            if (!aesResult.success) {
                return aesResult;
            }

            // Encrypt AES key with RSA
            const rsaResult = this.rsa.encrypt(aesKey, publicKey);
            if (!rsaResult.success) {
                return rsaResult;
            }

            return {
                success: true,
                encryptedData: aesResult.encrypted,
                encryptedKey: rsaResult.encrypted
            };
        } catch (error) {
            console.error('Hybrid encryption error:', error);
            return { success: false, message: 'Encryption failed' };
        }
    }

    /**
     * Decrypt data using hybrid approach
     */
    decrypt(encryptedData, encryptedKey, privateKey) {
        try {
            // Decrypt AES key with RSA
            const rsaResult = this.rsa.decrypt(encryptedKey, privateKey);
            if (!rsaResult.success) {
                return rsaResult;
            }

            const aesKey = rsaResult.decrypted;

            // Decrypt data with AES
            const aesResult = this.aes.decrypt(encryptedData, aesKey);
            return aesResult;
        } catch (error) {
            console.error('Hybrid decryption error:', error);
            return { success: false, message: 'Decryption failed' };
        }
    }
}

/**
 * Diffie-Hellman Key Exchange
 */
class DiffieHellmanKeyExchange {
    /**
     * Generate DH parameters and keys
     */
    generateKeys() {
        try {
            const dh = crypto.createDiffieHellman(2048);
            const publicKey = dh.generateKeys('base64');
            const privateKey = dh.getPrivateKey('base64');
            const prime = dh.getPrime('base64');
            const generator = dh.getGenerator('base64');

            return {
                success: true,
                publicKey,
                privateKey,
                prime,
                generator
            };
        } catch (error) {
            console.error('DH key generation error:', error);
            return { success: false, message: 'Key generation failed' };
        }
    }

    /**
     * Compute shared secret
     */
    computeSecret(privateKey, otherPublicKey, prime, generator) {
        try {
            const dh = crypto.createDiffieHellman(
                Buffer.from(prime, 'base64'),
                Buffer.from(generator, 'base64')
            );

            dh.setPrivateKey(Buffer.from(privateKey, 'base64'));
            dh.generateKeys();

            const secret = dh.computeSecret(Buffer.from(otherPublicKey, 'base64'));

            return {
                success: true,
                sharedSecret: secret.toString('base64')
            };
        } catch (error) {
            console.error('DH secret computation error:', error);
            return { success: false, message: 'Secret computation failed' };
        }
    }
}

module.exports = {
    AESEncryption,
    RSAEncryption,
    HybridEncryption,
    DiffieHellmanKeyExchange
};
