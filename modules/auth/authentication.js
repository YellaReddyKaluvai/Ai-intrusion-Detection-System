const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const db = require('../../config/database');

const SALT_ROUNDS = 12;
const OTP_EXPIRY_MINUTES = 5;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MINUTES = 30;

// Email transporter configuration
const transporter = nodemailer.createTransport({
    host: process.env.EMAIL_HOST,
    port: process.env.EMAIL_PORT,
    secure: false,
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASSWORD
    }
});

/**
 * Single-Factor Authentication: Register new user
 */
async function registerUser(username, email, password, role = 'user') {
    try {
        // Validate password strength
        if (!isPasswordStrong(password)) {
            return {
                success: false,
                message: 'Password must be at least 8 characters with uppercase, lowercase, number, and special character'
            };
        }

        // Generate salt and hash password
        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

        // Generate RSA key pair for the user
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });

        // Encrypt private key with user password (using newer API)
        const key = crypto.scryptSync(password, 'salt', 32);
        const iv = crypto.randomBytes(16);
        const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
        let privateKeyEncrypted = cipher.update(privateKey, 'utf8', 'hex');
        privateKeyEncrypted += cipher.final('hex');
        privateKeyEncrypted = iv.toString('hex') + ':' + privateKeyEncrypted;

        // Insert user into database
        const stmt = db.prepare(`
            INSERT INTO users (username, email, password_hash, role, public_key, encrypted_private_key, mfa_enabled) 
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `);

        const result = stmt.run(username, email, passwordHash, role, publicKey, privateKeyEncrypted, 1);

        return {
            success: true,
            message: 'User registered successfully',
            userId: result.lastInsertRowid
        };
    } catch (error) {
        if (error.message.includes('UNIQUE constraint failed')) {
            return { success: false, message: 'Username or email already exists' };
        }
        console.error('Registration error:', error);
        return { success: false, message: 'Registration failed' };
    }
}

/**
 * Single-Factor Authentication: Login with username/password
 */
async function loginUser(username, password, ipAddress) {
    try {
        // Get user from database
        const user = db.prepare('SELECT * FROM users WHERE username = ? OR email = ?').get(username, username);

        if (!user) {
            await logAuditAction(null, 'login_failed', 'authentication', ipAddress, 0, 'User not found');
            return { success: false, message: 'Invalid credentials' };
        }

        // Check if account is locked
        if (user.account_locked_until && new Date() < new Date(user.account_locked_until)) {
            return { success: false, message: 'Account is locked. Please try again later.' };
        }

        // Verify password
        const isValid = await bcrypt.compare(password, user.password_hash);

        if (!isValid) {
            // Increment failed attempts
            const failedAttempts = user.failed_login_attempts + 1;
            const shouldLock = failedAttempts >= MAX_FAILED_ATTEMPTS;
            const lockedUntil = shouldLock
                ? new Date(Date.now() + LOCKOUT_DURATION_MINUTES * 60000).toISOString()
                : null;

            db.prepare('UPDATE users SET failed_login_attempts = ?, account_locked_until = ? WHERE id = ?')
                .run(failedAttempts, lockedUntil, user.id);

            await logAuditAction(user.id, 'login_failed', 'authentication', ipAddress, 0, 'Invalid password');
            return { success: false, message: 'Invalid credentials' };
        }

        // Reset failed attempts on successful login
        db.prepare('UPDATE users SET failed_login_attempts = 0, account_locked_until = NULL WHERE id = ?')
            .run(user.id);

        // If MFA is enabled, generate and send OTP
        if (user.mfa_enabled) {
            const otp = await generateAndSendOTP(user.id, user.email);
            return {
                success: true,
                requiresMFA: true,
                userId: user.id,
                message: 'OTP sent to your email'
            };
        }

        // Generate JWT token
        const token = generateToken(user);
        await createSession(user.id, token, ipAddress);
        db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(new Date().toISOString(), user.id);
        await logAuditAction(user.id, 'login_success', 'authentication', ipAddress, 1);

        return {
            success: true,
            requiresMFA: false,
            token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role
            }
        };
    } catch (error) {
        console.error('Login error:', error);
        return { success: false, message: 'Login failed' };
    }
}

/**
 * Multi-Factor Authentication: Generate and send OTP
 */
async function generateAndSendOTP(userId, email) {
    try {
        // Generate 6-digit OTP
        const otp = crypto.randomInt(100000, 999999).toString();
        const expiresAt = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60000).toISOString();

        // Store OTP in database
        db.prepare('INSERT INTO otp_codes (user_id, code, expires_at) VALUES (?, ?, ?)')
            .run(userId, otp, expiresAt);

        // Send OTP via email
        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: email,
            subject: 'Your OTP for AI Intrusion Detection System',
            html: `
                <div style="font-family: Arial, sans-serif; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white;">
                    <h2>🔐 Security Verification</h2>
                    <p>Your OTP code is:</p>
                    <h1 style="font-size: 48px; letter-spacing: 10px; background: white; color: #667eea; padding: 20px; border-radius: 10px; text-align: center;">${otp}</h1>
                    <p>This code will expire in ${OTP_EXPIRY_MINUTES} minutes.</p>
                    <p style="font-size: 12px; margin-top: 30px;">If you didn't request this code, please ignore this email.</p>
                </div>
            `
        });

        return otp;
    } catch (error) {
        console.error('OTP generation error:', error);
        throw error;
    }
}

/**
 * Multi-Factor Authentication: Verify OTP
 */
async function verifyOTP(userId, otpCode, ipAddress) {
    try {
        const otp = db.prepare(`
            SELECT * FROM otp_codes 
            WHERE user_id = ? AND code = ? AND used = 0 AND expires_at > ? 
            ORDER BY created_at DESC LIMIT 1
        `).get(userId, otpCode, new Date().toISOString());

        if (!otp) {
            await logAuditAction(userId, 'otp_verification_failed', 'authentication', ipAddress, 0);
            return { success: false, message: 'Invalid or expired OTP' };
        }

        // Mark OTP as used
        db.prepare('UPDATE otp_codes SET used = 1 WHERE id = ?').run(otp.id);

        // Get user details
        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);

        // Generate JWT token
        const token = generateToken(user);
        await createSession(user.id, token, ipAddress);
        db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(new Date().toISOString(), user.id);
        await logAuditAction(userId, 'login_success_mfa', 'authentication', ipAddress, 1);

        return {
            success: true,
            token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role
            }
        };
    } catch (error) {
        console.error('OTP verification error:', error);
        return { success: false, message: 'OTP verification failed' };
    }
}

/**
 * Generate JWT token
 */
function generateToken(user) {
    return jwt.sign(
        {
            userId: user.id,
            username: user.username,
            role: user.role
        },
        process.env.JWT_SECRET,
        { expiresIn: '24h' }
    );
}

/**
 * Create session
 */
async function createSession(userId, token, ipAddress) {
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(); // 24 hours

    db.prepare('INSERT INTO sessions (user_id, token, ip_address, expires_at) VALUES (?, ?, ?, ?)')
        .run(userId, token, ipAddress, expiresAt);
}

/**
 * Verify JWT token
 */
function verifyToken(token) {
    try {
        return jwt.verify(token, process.env.JWT_SECRET);
    } catch (error) {
        return null;
    }
}

/**
 * Password strength validation
 */
function isPasswordStrong(password) {
    const minLength = 8;
    const hasUpperCase = /[A-Z]/.test(password);
    const hasLowerCase = /[a-z]/.test(password);
    const hasNumbers = /\d/.test(password);
    const hasSpecialChar = /[!@#$%^&*(),.?":{}|<>]/.test(password);

    return password.length >= minLength && hasUpperCase && hasLowerCase && hasNumbers && hasSpecialChar;
}

/**
 * Log audit action
 */
async function logAuditAction(userId, action, resource, ipAddress, success, errorMessage = null) {
    try {
        db.prepare('INSERT INTO audit_logs (user_id, action, resource, ip_address, success, error_message) VALUES (?, ?, ?, ?, ?, ?)')
            .run(userId, action, resource, ipAddress, success, errorMessage);
    } catch (error) {
        console.error('Audit log error:', error);
    }
}

module.exports = {
    registerUser,
    loginUser,
    generateAndSendOTP,
    verifyOTP,
    verifyToken,
    isPasswordStrong
};
