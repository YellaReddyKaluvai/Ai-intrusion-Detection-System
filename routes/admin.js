const express = require('express');
const router = express.Router();
const { authenticateToken } = require('./auth');
const { requireAdmin, getAccessControlMatrix, updatePermission } = require('../modules/auth/authorization');
const db = require('../config/database');

/**
 * Get Access Control Matrix
 */
router.get('/acm', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const matrix = await getAccessControlMatrix();
        res.json({ success: true, matrix });
    } catch (error) {
        console.error('Get ACM error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve ACM' });
    }
});

/**
 * Update ACM permission
 */
router.patch('/acm/permission', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { subjectRole, objectName, action, allowed } = req.body;

        if (!subjectRole || !objectName || !action || allowed === undefined) {
            return res.status(400).json({ success: false, message: 'Missing required fields' });
        }

        const result = await updatePermission(subjectRole, objectName, action, allowed);
        res.json(result);
    } catch (error) {
        console.error('Update permission error:', error);
        res.status(500).json({ success: false, message: 'Failed to update permission' });
    }
});

/**
 * Get all users
 */
router.get('/users', authenticateToken, requireAdmin, (req, res) => {
    try {
        const users = db.prepare(`
            SELECT id, username, email, role, mfa_enabled, created_at, last_login
            FROM users
            ORDER BY created_at DESC
        `).all();

        res.json({ success: true, users });
    } catch (error) {
        console.error('Get users error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve users' });
    }
});

/**
 * Update user role
 */
router.patch('/users/:id/role', authenticateToken, requireAdmin, (req, res) => {
    try {
        const { id } = req.params;
        const { role } = req.body;

        if (!role || !['admin', 'security_analyst', 'user'].includes(role)) {
            return res.status(400).json({ success: false, message: 'Invalid role' });
        }

        const result = db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, id);

        if (result.changes === 0) {
            return res.status(404).json({ success: false, message: 'User not found' });
        }

        res.json({ success: true, message: 'User role updated successfully' });
    } catch (error) {
        console.error('Update role error:', error);
        res.status(500).json({ success: false, message: 'Failed to update role' });
    }
});

/**
 * Get audit logs
 */
router.get('/audit-logs', authenticateToken, requireAdmin, (req, res) => {
    try {
        const { limit = 100 } = req.query;

        const logs = db.prepare(`
            SELECT al.*, u.username
            FROM audit_logs al
            LEFT JOIN users u ON al.user_id = u.id
            ORDER BY al.timestamp DESC
            LIMIT ?
        `).all(parseInt(limit));

        res.json({ success: true, logs });
    } catch (error) {
        console.error('Get audit logs error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve audit logs' });
    }
});

/**
 * Get system statistics
 */
router.get('/stats', authenticateToken, requireAdmin, (req, res) => {
    try {
        const totalUsers = db.prepare('SELECT COUNT(*) as count FROM users').get();
        const totalThreats = db.prepare('SELECT COUNT(*) as count FROM intrusion_logs').get();
        const activeThreats = db.prepare('SELECT COUNT(*) as count FROM intrusion_logs WHERE status IN (?, ?)').get('detected', 'investigating');
        const recentLogins = db.prepare('SELECT COUNT(*) as count FROM audit_logs WHERE action = ? AND timestamp > datetime(?, ?)').get('login_success', 'now', '-24 hours');

        res.json({
            success: true,
            stats: {
                totalUsers: totalUsers.count,
                totalThreats: totalThreats.count,
                activeThreats: activeThreats.count,
                recentLogins: recentLogins.count
            }
        });
    } catch (error) {
        console.error('Get stats error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve statistics' });
    }
});

module.exports = router;
