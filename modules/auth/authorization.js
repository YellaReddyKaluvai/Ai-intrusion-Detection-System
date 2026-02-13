const db = require('../../config/database');

/**
 * Access Control Matrix Implementation
 * Subjects: admin, security_analyst, user
 * Objects: threat_logs, system_config, reports
 * Actions: read, write, execute, delete
 */

/**
 * Check if a subject has permission to perform an action on an object
 */
async function checkPermission(subjectRole, objectName, action) {
    try {
        const permission = db.prepare(`
            SELECT acm.* 
            FROM access_control_matrix acm
            JOIN ac_objects obj ON acm.object_id = obj.id
            WHERE acm.subject_role = ? AND obj.object_name = ?
        `).get(subjectRole, objectName);

        if (!permission) {
            return false;
        }

        // Check specific permission based on action
        switch (action.toLowerCase()) {
            case 'read':
                return permission.can_read === 1;
            case 'write':
                return permission.can_write === 1;
            case 'execute':
                return permission.can_execute === 1;
            case 'delete':
                return permission.can_delete === 1;
            default:
                return false;
        }
    } catch (error) {
        console.error('Permission check error:', error);
        return false;
    }
}

/**
 * Get all permissions for a subject
 */
async function getSubjectPermissions(subjectRole) {
    try {
        const permissions = db.prepare(`
            SELECT obj.object_name, acm.can_read, acm.can_write, acm.can_execute, acm.can_delete
            FROM access_control_matrix acm
            JOIN ac_objects obj ON acm.object_id = obj.id
            WHERE acm.subject_role = ?
        `).all(subjectRole);

        return permissions;
    } catch (error) {
        console.error('Get permissions error:', error);
        return [];
    }
}

/**
 * Get the complete Access Control Matrix
 */
async function getAccessControlMatrix() {
    try {
        const matrix = db.prepare(`
            SELECT acm.*, obj.object_name, obj.description
            FROM access_control_matrix acm
            JOIN ac_objects obj ON acm.object_id = obj.id
            ORDER BY acm.subject_role, obj.object_name
        `).all();

        return matrix;
    } catch (error) {
        console.error('Get ACM error:', error);
        return [];
    }
}

/**
 * Update permission in the Access Control Matrix
 */
async function updatePermission(subjectRole, objectName, action, allowed) {
    try {
        const object = db.prepare('SELECT id FROM ac_objects WHERE object_name = ?').get(objectName);

        if (!object) {
            return { success: false, message: 'Object not found' };
        }

        const column = `can_${action.toLowerCase()}`;
        const validColumns = ['can_read', 'can_write', 'can_execute', 'can_delete'];

        if (!validColumns.includes(column)) {
            return { success: false, message: 'Invalid action' };
        }

        db.prepare(`
            UPDATE access_control_matrix 
            SET ${column} = ?, updated_at = ?
            WHERE subject_role = ? AND object_id = ?
        `).run(allowed ? 1 : 0, new Date().toISOString(), subjectRole, object.id);

        return { success: true, message: 'Permission updated successfully' };
    } catch (error) {
        console.error('Update permission error:', error);
        return { success: false, message: 'Failed to update permission' };
    }
}

/**
 * Middleware to require specific permission
 */
function requirePermission(objectName, action) {
    return async (req, res, next) => {
        try {
            if (!req.user) {
                return res.status(401).json({ success: false, message: 'Unauthorized' });
            }

            const hasPermission = await checkPermission(req.user.role, objectName, action);

            if (!hasPermission) {
                // Log unauthorized access attempt
                db.prepare('INSERT INTO audit_logs (user_id, action, resource, ip_address, success, error_message) VALUES (?, ?, ?, ?, ?, ?)')
                    .run(req.user.userId, `${action}_${objectName}`, objectName, req.ip, 0, 'Permission denied');

                return res.status(403).json({ success: false, message: 'Access denied' });
            }

            // Log successful access
            db.prepare('INSERT INTO audit_logs (user_id, action, resource, ip_address, success) VALUES (?, ?, ?, ?, ?)')
                .run(req.user.userId, `${action}_${objectName}`, objectName, req.ip, 1);

            next();
        } catch (error) {
            console.error('Permission middleware error:', error);
            res.status(500).json({ success: false, message: 'Internal server error' });
        }
    };
}

/**
 * Middleware to require admin role
 */
function requireAdmin(req, res, next) {
    if (!req.user || req.user.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Admin access required' });
    }
    next();
}

module.exports = {
    checkPermission,
    getSubjectPermissions,
    getAccessControlMatrix,
    updatePermission,
    requirePermission,
    requireAdmin
};
