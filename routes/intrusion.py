from flask import Blueprint, request, jsonify
from modules.auth.authorization import authenticate_token, require_permission
from config.database import query, execute

intrusion_bp = Blueprint('intrusion', __name__)

@intrusion_bp.route('/logs', methods=['GET'])
@authenticate_token
@require_permission('threat_logs', 'read')
def get_logs():
    """Get all intrusion logs"""
    try:
        limit = int(request.args.get('limit', 50))
        offset = int(request.args.get('offset', 0))
        severity = request.args.get('severity')
        status = request.args.get('status')
        
        sql = 'SELECT * FROM intrusion_logs WHERE 1=1'
        params = []
        
        if severity:
            sql += ' AND severity = ?'
            params.append(severity)
        
        if status:
            sql += ' AND status = ?'
            params.append(status)
        
        sql += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        logs = query(sql, params)
        return jsonify({'success': True, 'logs': logs})
    
    except Exception as e:
        print(f'Get logs error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve logs'}), 500

@intrusion_bp.route('/stats', methods=['GET'])
@authenticate_token
@require_permission('threat_logs', 'read')
def get_stats():
    """Get intrusion statistics"""
    try:
        by_severity = query('''
            SELECT severity, COUNT(*) as count 
            FROM intrusion_logs 
            GROUP BY severity
        ''')
        
        by_status = query('''
            SELECT status, COUNT(*) as count 
            FROM intrusion_logs 
            GROUP BY status
        ''')
        
        recent = query('''
            SELECT COUNT(*) as count 
            FROM intrusion_logs 
            WHERE timestamp > datetime('now', '-24 hours')
        ''', fetch_one=True)
        
        return jsonify({
            'success': True,
            'stats': {
                'bySeverity': by_severity,
                'byStatus': by_status,
                'last24Hours': recent['count'] if recent else 0
            }
        })
    
    except Exception as e:
        print(f'Get stats error: {e}')
        return jsonify({'success': False, 'message': 'Failed to retrieve statistics'}), 500

@intrusion_bp.route('/logs', methods=['POST'])
@authenticate_token
@require_permission('threat_logs', 'write')
def create_log():
    """Create new intrusion log"""
    try:
        data = request.get_json()
        threat_type = data.get('threat_type')
        severity = data.get('severity')
        source_ip = data.get('source_ip')
        destination_ip = data.get('destination_ip')
        description = data.get('description')
        
        if not threat_type or not severity:
            return jsonify({'success': False, 'message': 'Threat type and severity are required'}), 400
        
        result = execute('''
            INSERT INTO intrusion_logs (threat_type, severity, source_ip, destination_ip, description, detected_by)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', [threat_type, severity, source_ip, destination_ip, description, request.user['userId']])
        
        return jsonify({
            'success': True,
            'message': 'Intrusion log created',
            'logId': result['lastrowid']
        }), 201
    
    except Exception as e:
        print(f'Create log error: {e}')
        return jsonify({'success': False, 'message': 'Failed to create log'}), 500

@intrusion_bp.route('/logs/<int:log_id>', methods=['PATCH'])
@authenticate_token
@require_permission('threat_logs', 'write')
def update_log(log_id):
    """Update intrusion log"""
    try:
        data = request.get_json()
        status = data.get('status')
        description = data.get('description')
        
        updates = []
        params = []
        
        if status:
            updates.append('status = ?')
            params.append(status)
        
        if description:
            updates.append('description = ?')
            params.append(description)
        
        if status == 'resolved':
            from datetime import datetime
            updates.append('resolved_at = ?')
            params.append(datetime.now().isoformat())
        
        if not updates:
            return jsonify({'success': False, 'message': 'No updates provided'}), 400
        
        params.append(log_id)
        
        result = execute(f'''
            UPDATE intrusion_logs 
            SET {', '.join(updates)}
            WHERE id = ?
        ''', params)
        
        if result['rowcount'] == 0:
            return jsonify({'success': False, 'message': 'Log not found'}), 404
        
        return jsonify({'success': True, 'message': 'Log updated successfully'})
    
    except Exception as e:
        print(f'Update log error: {e}')
        return jsonify({'success': False, 'message': 'Failed to update log'}), 500

@intrusion_bp.route('/logs/<int:log_id>', methods=['DELETE'])
@authenticate_token
@require_permission('threat_logs', 'delete')
def delete_log(log_id):
    """Delete intrusion log"""
    try:
        result = execute('DELETE FROM intrusion_logs WHERE id = ?', [log_id])
        
        if result['rowcount'] == 0:
            return jsonify({'success': False, 'message': 'Log not found'}), 404
        
        return jsonify({'success': True, 'message': 'Log deleted successfully'})
    
    except Exception as e:
        print(f'Delete log error: {e}')
        return jsonify({'success': False, 'message': 'Failed to delete log'}), 500

# ============================================================================
# NETWORK MONITORING ENDPOINTS (Real-time threat detection)
# ============================================================================

@intrusion_bp.route('/network/config', methods=['GET'])
@authenticate_token
@require_permission('system_config', 'read')
def get_network_config():
    """Get network monitoring configuration"""
    try:
        from modules.intrusion.network_monitor import NetworkMonitor
        config = NetworkMonitor.get_config()
        return jsonify({'success': True, 'config': config})
    except Exception as e:
        print(f'Get network config error: {e}')
        return jsonify({'success': False, 'message': 'Failed to get configuration'}), 500

@intrusion_bp.route('/network/config', methods=['PUT'])
@authenticate_token
@require_permission('system_config', 'write')
def update_network_config():
    """Update network monitoring configuration (Admin only)"""
    try:
        from modules.intrusion.network_monitor import NetworkMonitor
        data = request.get_json()
        
        updated = []
        for key, value in data.items():
            if NetworkMonitor.update_config(key, value, request.user['userId']):
                updated.append(key)
        
        return jsonify({
            'success': True,
            'message': f'Updated {len(updated)} configuration(s)',
            'updated': updated
        })
    except Exception as e:
        print(f'Update network config error: {e}')
        return jsonify({'success': False, 'message': 'Failed to update configuration'}), 500

@intrusion_bp.route('/network/status', methods=['GET'])
@authenticate_token
@require_permission('threat_logs', 'read')
def get_network_status():
    """Get real-time network status"""
    try:
        from modules.intrusion.network_monitor import NetworkMonitor
        status = NetworkMonitor.get_network_status()
        return jsonify({'success': True, 'status': status})
    except Exception as e:
        print(f'Get network status error: {e}')
        return jsonify({'success': False, 'message': 'Failed to get status'}), 500

@intrusion_bp.route('/network/metrics', methods=['GET'])
@authenticate_token
@require_permission('threat_logs', 'read')
def get_network_metrics():
    """Get network metrics history"""
    try:
        from modules.intrusion.network_monitor import NetworkMonitor
        metric_type = request.args.get('type')
        hours = int(request.args.get('hours', 24))
        
        metrics = NetworkMonitor.get_metrics_history(metric_type, hours)
        return jsonify({'success': True, 'metrics': metrics})
    except Exception as e:
        print(f'Get network metrics error: {e}')
        return jsonify({'success': False, 'message': 'Failed to get metrics'}), 500
