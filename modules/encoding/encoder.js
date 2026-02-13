const QRCode = require('qrcode');

/**
 * Base64 Encoding/Decoding
 */
class Base64Encoder {
    /**
     * Encode text to Base64
     */
    encode(text) {
        try {
            const encoded = Buffer.from(text, 'utf8').toString('base64');
            return {
                success: true,
                encoded: encoded
            };
        } catch (error) {
            console.error('Base64 encoding error:', error);
            return { success: false, message: 'Encoding failed' };
        }
    }

    /**
     * Decode Base64 to text
     */
    decode(encoded) {
        try {
            const decoded = Buffer.from(encoded, 'base64').toString('utf8');
            return {
                success: true,
                decoded: decoded
            };
        } catch (error) {
            console.error('Base64 decoding error:', error);
            return { success: false, message: 'Decoding failed' };
        }
    }

    /**
     * Encode binary data to Base64
     */
    encodeBinary(buffer) {
        try {
            const encoded = buffer.toString('base64');
            return {
                success: true,
                encoded: encoded
            };
        } catch (error) {
            console.error('Binary encoding error:', error);
            return { success: false, message: 'Encoding failed' };
        }
    }

    /**
     * Decode Base64 to binary
     */
    decodeBinary(encoded) {
        try {
            const buffer = Buffer.from(encoded, 'base64');
            return {
                success: true,
                buffer: buffer
            };
        } catch (error) {
            console.error('Binary decoding error:', error);
            return { success: false, message: 'Decoding failed' };
        }
    }
}

/**
 * QR Code Generator
 */
class QRCodeGenerator {
    /**
     * Generate QR code as data URL
     */
    async generateDataURL(data, options = {}) {
        try {
            const defaultOptions = {
                errorCorrectionLevel: 'H',
                type: 'image/png',
                quality: 0.92,
                margin: 1,
                color: {
                    dark: '#000000',
                    light: '#FFFFFF'
                },
                width: 300
            };

            const qrOptions = { ...defaultOptions, ...options };
            const dataURL = await QRCode.toDataURL(data, qrOptions);

            return {
                success: true,
                dataURL: dataURL
            };
        } catch (error) {
            console.error('QR code generation error:', error);
            return { success: false, message: 'QR code generation failed' };
        }
    }

    /**
     * Generate QR code as buffer
     */
    async generateBuffer(data, options = {}) {
        try {
            const defaultOptions = {
                errorCorrectionLevel: 'H',
                type: 'png',
                margin: 1,
                width: 300
            };

            const qrOptions = { ...defaultOptions, ...options };
            const buffer = await QRCode.toBuffer(data, qrOptions);

            return {
                success: true,
                buffer: buffer
            };
        } catch (error) {
            console.error('QR code buffer generation error:', error);
            return { success: false, message: 'QR code generation failed' };
        }
    }

    /**
     * Generate authentication QR code
     */
    async generateAuthQR(userId, username, token) {
        try {
            const authData = JSON.stringify({
                userId: userId,
                username: username,
                token: token,
                timestamp: new Date().toISOString(),
                type: 'authentication'
            });

            return await this.generateDataURL(authData, {
                color: {
                    dark: '#667eea',
                    light: '#FFFFFF'
                }
            });
        } catch (error) {
            console.error('Auth QR generation error:', error);
            return { success: false, message: 'Auth QR generation failed' };
        }
    }

    /**
     * Generate encrypted data QR code
     */
    async generateEncryptedQR(encryptedData) {
        try {
            return await this.generateDataURL(encryptedData, {
                errorCorrectionLevel: 'H',
                width: 400
            });
        } catch (error) {
            console.error('Encrypted QR generation error:', error);
            return { success: false, message: 'Encrypted QR generation failed' };
        }
    }

    /**
     * Generate session QR code
     */
    async generateSessionQR(sessionId, expiresAt) {
        try {
            const sessionData = JSON.stringify({
                sessionId: sessionId,
                expiresAt: expiresAt,
                type: 'session'
            });

            return await this.generateDataURL(sessionData, {
                color: {
                    dark: '#10b981',
                    light: '#FFFFFF'
                }
            });
        } catch (error) {
            console.error('Session QR generation error:', error);
            return { success: false, message: 'Session QR generation failed' };
        }
    }
}

/**
 * Hex Encoding/Decoding
 */
class HexEncoder {
    /**
     * Encode text to hexadecimal
     */
    encode(text) {
        try {
            const encoded = Buffer.from(text, 'utf8').toString('hex');
            return {
                success: true,
                encoded: encoded
            };
        } catch (error) {
            console.error('Hex encoding error:', error);
            return { success: false, message: 'Encoding failed' };
        }
    }

    /**
     * Decode hexadecimal to text
     */
    decode(encoded) {
        try {
            const decoded = Buffer.from(encoded, 'hex').toString('utf8');
            return {
                success: true,
                decoded: decoded
            };
        } catch (error) {
            console.error('Hex decoding error:', error);
            return { success: false, message: 'Decoding failed' };
        }
    }
}

module.exports = {
    Base64Encoder,
    QRCodeGenerator,
    HexEncoder
};
