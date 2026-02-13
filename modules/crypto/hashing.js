const crypto = require('crypto');
const bcrypt = require('bcrypt');

/**
 * Password Hashing with Salt using bcrypt
 */
class PasswordHasher {
    constructor() {
        this.saltRounds = 12;
    }

    /**
     * Hash password with automatic salt generation
     */
    async hashPassword(password) {
        try {
            const hash = await bcrypt.hash(password, this.saltRounds);
            return {
                success: true,
                hash: hash
            };
        } catch (error) {
            console.error('Password hashing error:', error);
            return { success: false, message: 'Hashing failed' };
        }
    }

    /**
     * Verify password against hash
     */
    async verifyPassword(password, hash) {
        try {
            const isValid = await bcrypt.compare(password, hash);
            return {
                success: true,
                isValid: isValid
            };
        } catch (error) {
            console.error('Password verification error:', error);
            return { success: false, message: 'Verification failed' };
        }
    }
}

/**
 * SHA-256 Hashing
 */
class SHA256Hasher {
    /**
     * Hash data with SHA-256
     */
    hash(data) {
        try {
            const hash = crypto.createHash('sha256').update(data).digest('hex');
            return {
                success: true,
                hash: hash
            };
        } catch (error) {
            console.error('SHA-256 hashing error:', error);
            return { success: false, message: 'Hashing failed' };
        }
    }

    /**
     * Hash data with salt
     */
    hashWithSalt(data, salt = null) {
        try {
            const useSalt = salt || crypto.randomBytes(16).toString('hex');
            const hash = crypto.createHash('sha256').update(data + useSalt).digest('hex');

            return {
                success: true,
                hash: hash,
                salt: useSalt
            };
        } catch (error) {
            console.error('SHA-256 hashing with salt error:', error);
            return { success: false, message: 'Hashing failed' };
        }
    }

    /**
     * Verify hash
     */
    verify(data, hash, salt = '') {
        try {
            const computedHash = crypto.createHash('sha256').update(data + salt).digest('hex');
            return {
                success: true,
                isValid: computedHash === hash
            };
        } catch (error) {
            console.error('Hash verification error:', error);
            return { success: false, message: 'Verification failed' };
        }
    }
}

/**
 * Digital Signature using RSA and SHA-256
 */
class DigitalSignature {
    /**
     * Sign data with private key
     */
    sign(data, privateKey) {
        try {
            // Create hash of data
            const hash = crypto.createHash('sha256').update(data).digest();

            // Sign hash with private key
            const signature = crypto.sign('sha256', hash, {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_PSS_PADDING
            });

            return {
                success: true,
                signature: signature.toString('base64'),
                hash: hash.toString('hex')
            };
        } catch (error) {
            console.error('Digital signature error:', error);
            return { success: false, message: 'Signing failed' };
        }
    }

    /**
     * Verify signature with public key
     */
    verify(data, signature, publicKey) {
        try {
            // Create hash of data
            const hash = crypto.createHash('sha256').update(data).digest();

            // Verify signature
            const isValid = crypto.verify(
                'sha256',
                hash,
                {
                    key: publicKey,
                    padding: crypto.constants.RSA_PKCS1_PSS_PADDING
                },
                Buffer.from(signature, 'base64')
            );

            return {
                success: true,
                isValid: isValid,
                hash: hash.toString('hex')
            };
        } catch (error) {
            console.error('Signature verification error:', error);
            return { success: false, message: 'Verification failed' };
        }
    }

    /**
     * Sign data with timestamp for non-repudiation
     */
    signWithTimestamp(data, privateKey) {
        try {
            const timestamp = new Date().toISOString();
            const dataWithTimestamp = `${data}|${timestamp}`;

            const result = this.sign(dataWithTimestamp, privateKey);

            if (result.success) {
                return {
                    success: true,
                    signature: result.signature,
                    hash: result.hash,
                    timestamp: timestamp
                };
            }

            return result;
        } catch (error) {
            console.error('Timestamped signature error:', error);
            return { success: false, message: 'Signing failed' };
        }
    }

    /**
     * Verify timestamped signature
     */
    verifyWithTimestamp(data, signature, timestamp, publicKey) {
        try {
            const dataWithTimestamp = `${data}|${timestamp}`;
            return this.verify(dataWithTimestamp, signature, publicKey);
        } catch (error) {
            console.error('Timestamped verification error:', error);
            return { success: false, message: 'Verification failed' };
        }
    }
}

/**
 * HMAC (Hash-based Message Authentication Code)
 */
class HMAC {
    /**
     * Generate HMAC
     */
    generate(data, secret) {
        try {
            const hmac = crypto.createHmac('sha256', secret).update(data).digest('hex');
            return {
                success: true,
                hmac: hmac
            };
        } catch (error) {
            console.error('HMAC generation error:', error);
            return { success: false, message: 'HMAC generation failed' };
        }
    }

    /**
     * Verify HMAC
     */
    verify(data, hmac, secret) {
        try {
            const computedHmac = crypto.createHmac('sha256', secret).update(data).digest('hex');
            const isValid = crypto.timingSafeEqual(
                Buffer.from(hmac, 'hex'),
                Buffer.from(computedHmac, 'hex')
            );

            return {
                success: true,
                isValid: isValid
            };
        } catch (error) {
            console.error('HMAC verification error:', error);
            return { success: false, message: 'HMAC verification failed' };
        }
    }
}

module.exports = {
    PasswordHasher,
    SHA256Hasher,
    DigitalSignature,
    HMAC
};
