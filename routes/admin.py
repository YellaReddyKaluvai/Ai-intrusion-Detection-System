from flask import Blueprint, request, jsonify
from modules.auth.authorization import authenticate_token, require_admin, get_access_control_matrix, update_permission
from config.database import query, execute

admin_bp = Blueprint('admin', __name__)

@admin_bp.route('/acm', methods=['GET'])
@authenticate_token
@require_admin
def get_acm():
    """Get Access Control Matrix"""
    try:
        matrix = get_access_control_matrix()
        return jsonify({'success': True, 'matrix': matrix})
    except Exception as e:
        print(f'Get ACM error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve ACM'}), 500

@admin_bp.route('/acm/permission', methods=['PATCH'])
@authenticate_token
@require_admin
def update_acm_permission():
    """Update ACM permission"""
    try:
        data = request.get_json()
        subject_role = data.get('subjectRole')
        object_name = data.get('objectName')
        action = data.get('action')
        allowed = data.get('allowed')
        
        if not subject_role or not object_name or not action or allowed is None:
            return jsonify({'success': False, 'message': 'Missing required fields'}), 400
        
        result = update_permission(subject_role, object_name, action, allowed)
        return jsonify(result)
    except Exception as e:
        print(f'Update permission error: {e}')
        return jsonify({'success': False, 'message': 'Failed to update permission'}), 500

@admin_bp.route('/users', methods=['GET'])
@authenticate_token
@require_admin
def get_users():
    """Get all users"""
    try:
        users = query('''
            SELECT id, username, email, role, mfa_enabled, created_at, last_login
            FROM users
            ORDER BY created_at DESC
        ''')
        return jsonify({'success': True, 'users': users})
    except Exception as e:
        print(f'Get users error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve users'}), 500

@admin_bp.route('/users/<int:user_id>/role', methods=['PATCH'])
@authenticate_token
@require_admin
def update_user_role(user_id):
    """Update user role"""
    try:
        data = request.get_json()
        role = data.get('role')
        
        if not role or role not in ['admin', 'security_analyst', 'user']:
            return jsonify({'success': False, 'message': 'Invalid role'}), 400
        
        result = execute('UPDATE users SET role = ? WHERE id = ?', [role, user_id])
        
        if result['rowcount'] == 0:
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        return jsonify({'success': True, 'message': 'User role updated successfully'})
    except Exception as e:
        print(f'Update role error: {e}')
        return jsonify({'success': False, 'message': 'Failed to update role'}), 500

@admin_bp.route('/audit-logs', methods=['GET'])
@authenticate_token
@require_admin
def get_audit_logs():
    """Get audit logs"""
    try:
        limit = int(request.args.get('limit', 100))
        
        logs = query('''
            SELECT al.*, u.username
            FROM audit_logs al
            LEFT JOIN users u ON al.user_id = u.id
            ORDER BY al.timestamp DESC
            LIMIT ?
        ''', [limit])
        
        return jsonify({'success': True, 'logs': logs})
    except Exception as e:
        print(f'Get audit logs error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve audit logs'}), 500

@admin_bp.route('/stats', methods=['GET'])
@authenticate_token
@require_admin
def get_system_stats():
    """Get system statistics"""
    try:
        total_users = query('SELECT COUNT(*) as count FROM users', fetch_one=True)
        total_threats = query('SELECT COUNT(*) as count FROM intrusion_logs', fetch_one=True)
        active_threats = query('SELECT COUNT(*) as count FROM intrusion_logs WHERE status IN (?, ?)', ['detected', 'investigating'], fetch_one=True)
        recent_logins = query('SELECT COUNT(*) as count FROM audit_logs WHERE action = ? AND timestamp > datetime(?, ?)', ['login_success', 'now', '-24 hours'], fetch_one=True)
        
        return jsonify({
            'success': True,
            'stats': {
                'totalUsers': total_users['count'] if total_users else 0,
                'totalThreats': total_threats['count'] if total_threats else 0,
                'activeThreats': active_threats['count'] if active_threats else 0,
                'recentLogins': recent_logins['count'] if recent_logins else 0
            }
        })
    except Exception as e:
        print(f'Get stats error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve statistics'}), 500
