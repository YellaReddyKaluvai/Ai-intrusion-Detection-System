const express = require('express');
const router = express.Router();
const { authenticateToken } = require('./auth');
const { requirePermission } = require('../modules/auth/authorization');
const db = require('../config/database');

/**
 * Get all intrusion logs
 */
router.get('/logs', authenticateToken, requirePermission('threat_logs', 'read'), (req, res) => {
    try {
        const { limit = 50, offset = 0, severity, status } = req.query;

        let query = 'SELECT * FROM intrusion_logs WHERE 1=1';
        const params = [];

        if (severity) {
            query += ' AND severity = ?';
            params.push(severity);
        }

        if (status) {
            query += ' AND status = ?';
            params.push(status);
        }

        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?';
        params.push(parseInt(limit), parseInt(offset));

        const logs = db.prepare(query).all(...params);

        res.json({ success: true, logs });
    } catch (error) {
        console.error('Get logs error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve logs' });
    }
});

/**
 * Get intrusion statistics
 */
router.get('/stats', authenticateToken, requirePermission('threat_logs', 'read'), (req, res) => {
    try {
        const bySeverity = db.prepare(`
            SELECT severity, COUNT(*) as count 
            FROM intrusion_logs 
            GROUP BY severity
        `).all();

        const byStatus = db.prepare(`
            SELECT status, COUNT(*) as count 
            FROM intrusion_logs 
            GROUP BY status
        `).all();

        const recent = db.prepare(`
            SELECT COUNT(*) as count 
            FROM intrusion_logs 
            WHERE timestamp > datetime('now', '-24 hours')
        `).get();

        res.json({
            success: true,
            stats: {
                bySeverity,
                byStatus,
                last24Hours: recent.count
            }
        });
    } catch (error) {
        console.error('Get stats error:', error);
        res.status(500).json({ success: false, message: 'Failed to retrieve statistics' });
    }
});

/**
 * Create new intrusion log
 */
router.post('/logs', authenticateToken, requirePermission('threat_logs', 'write'), (req, res) => {
    try {
        const { threat_type, severity, source_ip, destination_ip, description } = req.body;

        if (!threat_type || !severity) {
            return res.status(400).json({ success: false, message: 'Threat type and severity are required' });
        }

        const result = db.prepare(`
            INSERT INTO intrusion_logs (threat_type, severity, source_ip, destination_ip, description, detected_by)
            VALUES (?, ?, ?, ?, ?, ?)
        `).run(threat_type, severity, source_ip, destination_ip, description, req.user.userId);

        res.status(201).json({
            success: true,
            message: 'Intrusion log created',
            logId: result.lastInsertRowid
        });
    } catch (error) {
        console.error('Create log error:', error);
        res.status(500).json({ success: false, message: 'Failed to create log' });
    }
});

/**
 * Update intrusion log
 */
router.patch('/logs/:id', authenticateToken, requirePermission('threat_logs', 'write'), (req, res) => {
    try {
        const { id } = req.params;
        const { status, description } = req.body;

        const updates = [];
        const params = [];

        if (status) {
            updates.push('status = ?');
            params.push(status);
        }

        if (description) {
            updates.push('description = ?');
            params.push(description);
        }

        if (status === 'resolved') {
            updates.push('resolved_at = ?');
            params.push(new Date().toISOString());
        }

        if (updates.length === 0) {
            return res.status(400).json({ success: false, message: 'No updates provided' });
        }

        params.push(id);

        const result = db.prepare(`
            UPDATE intrusion_logs 
            SET ${updates.join(', ')}
            WHERE id = ?
        `).run(...params);

        if (result.changes === 0) {
            return res.status(404).json({ success: false, message: 'Log not found' });
        }

        res.json({ success: true, message: 'Log updated successfully' });
    } catch (error) {
        console.error('Update log error:', error);
        res.status(500).json({ success: false, message: 'Failed to update log' });
    }
});

/**
 * Delete intrusion log
 */
router.delete('/logs/:id', authenticateToken, requirePermission('threat_logs', 'delete'), (req, res) => {
    try {
        const { id } = req.params;

        const result = db.prepare('DELETE FROM intrusion_logs WHERE id = ?').run(id);

        if (result.changes === 0) {
            return res.status(404).json({ success: false, message: 'Log not found' });
        }

        res.json({ success: true, message: 'Log deleted successfully' });
    } catch (error) {
        console.error('Delete log error:', error);
        res.status(500).json({ success: false, message: 'Failed to delete log' });
    }
});

module.exports = router;
