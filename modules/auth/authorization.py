from functools import wraps
from flask import request, jsonify
from config.database import query, execute
from modules.auth.authentication import verify_token
from datetime import datetime

def check_permission(subject_role, object_name, action):
    """Check if a subject has permission to perform an action on an object"""
    try:
        permission = query(
            '''SELECT acm.* 
               FROM access_control_matrix acm
               JOIN ac_objects obj ON acm.object_id = obj.id
               WHERE acm.subject_role = ? AND obj.object_name = ?''',
            [subject_role, object_name],
            fetch_one=True
        )
        
        if not permission:
            return False
        
        # Check specific permission based on action
        action_map = {
            'read': 'can_read',
            'write': 'can_write',
            'execute': 'can_execute',
            'delete': 'can_delete'
        }
        
        column = action_map.get(action.lower())
        if not column:
            return False
        
        return permission[column] == 1
    
    except Exception as e:
        print(f'Permission check error: {e}')
        return False

def get_subject_permissions(subject_role):
    """Get all permissions for a subject"""
    try:
        permissions = query(
            '''SELECT obj.object_name, acm.can_read, acm.can_write, acm.can_execute, acm.can_delete
               FROM access_control_matrix acm
               JOIN ac_objects obj ON acm.object_id = obj.id
               WHERE acm.subject_role = ?''',
            [subject_role]
        )
        return permissions
    except Exception as e:
        print(f'Get permissions error: {e}')
        return []

def get_access_control_matrix():
    """Get the complete Access Control Matrix"""
    try:
        matrix = query(
            '''SELECT acm.*, obj.object_name, obj.description
               FROM access_control_matrix acm
               JOIN ac_objects obj ON acm.object_id = obj.id
               ORDER BY acm.subject_role, obj.object_name'''
        )
        return matrix
    except Exception as e:
        print(f'Get ACM error: {e}')
        return []

def update_permission(subject_role, object_name, action, allowed):
    """Update permission in the Access Control Matrix"""
    try:
        obj = query(
            'SELECT id FROM ac_objects WHERE object_name = ?',
            [object_name],
            fetch_one=True
        )
        
        if not obj:
            return {'success': False, 'message': 'Object not found'}
        
        column = f'can_{action.lower()}'
        valid_columns = ['can_read', 'can_write', 'can_execute', 'can_delete']
        
        if column not in valid_columns:
            return {'success': False, 'message': 'Invalid action'}
        
        execute(
            f'''UPDATE access_control_matrix 
                SET {column} = ?, updated_at = ?
                WHERE subject_role = ? AND object_id = ?''',
            [1 if allowed else 0, datetime.now().isoformat(), subject_role, obj['id']]
        )
        
        return {'success': True, 'message': 'Permission updated successfully'}
    
    except Exception as e:
        print(f'Update permission error: {e}')
        return {'success': False, 'message': 'Failed to update permission'}

# Flask decorators for authorization

def authenticate_token(f):
    """Decorator to authenticate JWT token"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({'success': False, 'message': 'Access token required'}), 401
        
        try:
            token = auth_header.split(' ')[1]
        except IndexError:
            return jsonify({'success': False, 'message': 'Invalid authorization header'}), 401
        
        decoded = verify_token(token)
        if not decoded:
            return jsonify({'success': False, 'message': 'Invalid or expired token'}), 403
        
        request.user = decoded
        return f(*args, **kwargs)
    
    return decorated_function

def require_permission(object_name, action):
    """Decorator to require specific permission"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(request, 'user'):
                return jsonify({'success': False, 'message': 'Unauthorized'}), 401
            
            has_permission = check_permission(request.user['role'], object_name, action)
            
            if not has_permission:
                # Log unauthorized access attempt
                execute(
                    'INSERT INTO audit_logs (user_id, action, resource, ip_address, success, error_message) VALUES (?, ?, ?, ?, ?, ?)',
                    [request.user['userId'], f'{action}_{object_name}', object_name, request.remote_addr, 0, 'Permission denied']
                )
                return jsonify({'success': False, 'message': 'Access denied'}), 403
            
            # Log successful access
            execute(
                'INSERT INTO audit_logs (user_id, action, resource, ip_address, success) VALUES (?, ?, ?, ?, ?)',
                [request.user['userId'], f'{action}_{object_name}', object_name, request.remote_addr, 1]
            )
            
            return f(*args, **kwargs)
        
        return decorated_function
    return decorator

def require_admin(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not hasattr(request, 'user') or request.user['role'] != 'admin':
            return jsonify({'success': False, 'message': 'Admin access required'}), 403
        return f(*args, **kwargs)
    
    return decorated_function
