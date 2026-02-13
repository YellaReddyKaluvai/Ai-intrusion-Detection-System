const express = require('express');
const router = express.Router();
const { registerUser, loginUser, verifyOTP, verifyToken } = require('../modules/auth/authentication');
const { getUserPermissions } = require('../modules/auth/authorization');
const { QRCodeGenerator } = require('../modules/encoding/encoder');

/**
 * Authentication middleware
 */
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ success: false, message: 'Access token required' });
    }

    const decoded = verifyToken(token);
    if (!decoded) {
        return res.status(403).json({ success: false, message: 'Invalid or expired token' });
    }

    req.user = decoded;
    next();
}

/**
 * Register new user
 */
router.post('/register', async (req, res) => {
    try {
        const { username, email, password, role } = req.body;

        if (!username || !email || !password) {
            return res.status(400).json({
                success: false,
                message: 'Username, email, and password are required'
            });
        }

        const result = await registerUser(username, email, password, role);
        res.status(result.success ? 201 : 400).json(result);
    } catch (error) {
        console.error('Register route error:', error);
        res.status(500).json({ success: false, message: 'Registration failed' });
    }
});

/**
 * Login user
 */
router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        const ipAddress = req.ip || req.connection.remoteAddress;

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: 'Username and password are required'
            });
        }

        const result = await loginUser(username, password, ipAddress);
        res.status(result.success ? 200 : 401).json(result);
    } catch (error) {
        console.error('Login route error:', error);
        res.status(500).json({ success: false, message: 'Login failed' });
    }
});

/**
 * Verify OTP for MFA
 */
router.post('/verify-otp', async (req, res) => {
    try {
        const { userId, otp } = req.body;
        const ipAddress = req.ip || req.connection.remoteAddress;

        if (!userId || !otp) {
            return res.status(400).json({
                success: false,
                message: 'User ID and OTP are required'
            });
        }

        const result = await verifyOTP(userId, otp, ipAddress);
        res.status(result.success ? 200 : 401).json(result);
    } catch (error) {
        console.error('OTP verification route error:', error);
        res.status(500).json({ success: false, message: 'OTP verification failed' });
    }
});

/**
 * Get current user info
 */
router.get('/me', authenticateToken, async (req, res) => {
    try {
        const permissions = await getUserPermissions(req.user.userId);
        res.json({
            success: true,
            user: req.user,
            permissions: permissions
        });
    } catch (error) {
        console.error('Get user info error:', error);
        res.status(500).json({ success: false, message: 'Failed to get user info' });
    }
});

/**
 * Generate authentication QR code
 */
router.get('/qr-code', authenticateToken, async (req, res) => {
    try {
        const qrGenerator = new QRCodeGenerator();
        const result = await qrGenerator.generateAuthQR(
            req.user.userId,
            req.user.username,
            req.headers['authorization'].split(' ')[1]
        );

        res.json(result);
    } catch (error) {
        console.error('QR code generation error:', error);
        res.status(500).json({ success: false, message: 'QR code generation failed' });
    }
});

/**
 * Logout
 */
router.post('/logout', authenticateToken, (req, res) => {
    // In a production app, you would invalidate the session here
    res.json({ success: true, message: 'Logged out successfully' });
});

module.exports = router;
module.exports.authenticateToken = authenticateToken;
