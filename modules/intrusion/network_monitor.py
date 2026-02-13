"""
Network Monitoring Module for AI Intrusion Detection System
Tracks real-time network metrics and detects anomalies
"""
from datetime import datetime, timedelta
from config.database import query, execute
import json

class NetworkMonitor:
    """Real-time network monitoring and threat detection"""
    
    @staticmethod
    def get_config(key=None):
        """Get network configuration"""
        if key:
            result = query(
                'SELECT config_value FROM network_config WHERE config_key = ?',
                [key],
                fetch_one=True
            )
            return result['config_value'] if result else None
        else:
            configs = query('SELECT config_key, config_value, description FROM network_config')
            return {c['config_key']: {'value': c['config_value'], 'description': c['description']} for c in configs}
    
    @staticmethod
    def update_config(key, value, user_id):
        """Update network configuration"""
        try:
            execute(
                'UPDATE network_config SET config_value = ?, updated_by = ?, updated_at = ? WHERE config_key = ?',
                [str(value), user_id, datetime.now().isoformat(), key]
            )
            return True
        except Exception as e:
            print(f'Config update error: {e}')
            return False
    
    @staticmethod
    def track_metric(metric_type, value, source_ip=None, additional_data=None):
        """Log a network metric"""
        try:
            data_json = json.dumps(additional_data) if additional_data else None
            execute(
                'INSERT INTO network_metrics (metric_type, metric_value, source_ip, additional_data) VALUES (?, ?, ?, ?)',
                [metric_type, value, source_ip, data_json]
            )
            
            # Check if monitoring is enabled
            if NetworkMonitor.get_config('monitoring_enabled') == 'true':
                NetworkMonitor.check_thresholds(metric_type)
        except Exception as e:
            print(f'Metric tracking error: {e}')
    
    @staticmethod
    def get_active_user_count():
        """Count currently active sessions (not expired)"""
        result = query(
            '''SELECT COUNT(DISTINCT user_id) as count 
               FROM sessions 
               WHERE expires_at > ?''',
            [datetime.now().isoformat()],
            fetch_one=True
        )
        return result['count'] if result else 0
    
    @staticmethod
    def get_metric_count_last_minute(metric_type):
        """Get count of specific metric in the last minute"""
        one_min_ago = (datetime.now() - timedelta(minutes=1)).isoformat()
        result = query(
            '''SELECT COUNT(*) as count 
               FROM network_metrics 
               WHERE metric_type = ? AND timestamp > ?''',
            [metric_type, one_min_ago],
            fetch_one=True
        )
        return result['count'] if result else 0
    
    @staticmethod
    def check_thresholds(metric_type=None):
        """Check if any thresholds are exceeded and generate threats"""
        if NetworkMonitor.get_config('auto_threat_detection') != 'true':
            return
        
        threats_detected = []
        
        # Check concurrent users
        active_users = NetworkMonitor.get_active_user_count()
        max_users = int(NetworkMonitor.get_config('max_concurrent_users') or 100)
        if active_users > max_users:
            threat = NetworkMonitor.generate_threat_alert(
                'Concurrent User Limit Exceeded',
                'critical',
                f'Active users ({active_users}) exceeded maximum allowed ({max_users})',
                {'current': active_users, 'limit': max_users, 'type': 'concurrent_users'}
            )
            threats_detected.append(threat)
        
        # Check login attempts per minute
        login_attempts = NetworkMonitor.get_metric_count_last_minute('login_attempt')
        max_logins = int(NetworkMonitor.get_config('max_login_attempts_per_min') or 10)
        if login_attempts > max_logins:
            threat = NetworkMonitor.generate_threat_alert(
                'Excessive Login Attempts',
                'high',
                f'Login attempts ({login_attempts}/min) exceeded threshold ({max_logins}/min)',
                {'current': login_attempts, 'limit': max_logins, 'type': 'login_rate'}
            )
            threats_detected.append(threat)
        
        # Check failed login attempts per minute
        failed_logins = NetworkMonitor.get_metric_count_last_minute('failed_login')
        max_failed = int(NetworkMonitor.get_config('max_failed_logins_per_min') or 5)
        if failed_logins > max_failed:
            threat = NetworkMonitor.generate_threat_alert(
                'Brute Force Attack Detected',
                'critical',
                f'Failed login attempts ({failed_logins}/min) exceeded threshold ({max_failed}/min) - Possible brute force attack',
                {'current': failed_logins, 'limit': max_failed, 'type': 'brute_force'}
            )
            threats_detected.append(threat)
        
        return threats_detected
    
    @staticmethod
    def generate_threat_alert(threat_type, severity, description, metadata):
        """Generate a REAL threat alert in intrusion logs"""
        try:
            # Check if similar threat was created in last 5 minutes to avoid duplicates
            five_min_ago = (datetime.now() - timedelta(minutes=5)).isoformat()
            existing = query(
                '''SELECT id FROM intrusion_logs 
                   WHERE threat_type = ? AND timestamp > ?''',
                [threat_type, five_min_ago],
                fetch_one=True
            )
            
            if existing:
                print(f'⚠️ Similar threat already logged recently: {threat_type}')
                return None
            
            # Create new threat log
            result = execute(
                '''INSERT INTO intrusion_logs 
                   (threat_type, severity, source_ip, description, status, detected_by)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                [
                    threat_type,
                    severity,
                    metadata.get('source_ip', 'System Monitor'),
                    description,
                    'detected',
                    None  # System-generated
                ]
            )
            
            print(f'🚨 REAL THREAT DETECTED: {threat_type} - {description}')
            return {
                'id': result['lastrowid'],
                'type': threat_type,
                'severity': severity,
                'description': description
            }
        except Exception as e:
            print(f'Threat alert error: {e}')
            return None
    
    @staticmethod
    def get_network_status():
        """Get current network status vs. limits"""
        active_users = NetworkMonitor.get_active_user_count()
        max_users = int(NetworkMonitor.get_config('max_concurrent_users') or 100)
        
        login_attempts = NetworkMonitor.get_metric_count_last_minute('login_attempt')
        max_logins = int(NetworkMonitor.get_config('max_login_attempts_per_min') or 10)
        
        failed_logins = NetworkMonitor.get_metric_count_last_minute('failed_login')
        max_failed = int(NetworkMonitor.get_config('max_failed_logins_per_min') or 5)
        
        return {
            'active_users': {
                'current': active_users,
                'limit': max_users,
                'percentage': round((active_users / max_users) * 100, 1),
                'status': 'critical' if active_users > max_users else 'warning' if active_users > (max_users * 0.8) else 'normal'
            },
            'login_attempts': {
                'current': login_attempts,
                'limit': max_logins,
                'percentage': round((login_attempts / max_logins) * 100, 1) if max_logins > 0 else 0,
                'status': 'critical' if login_attempts > max_logins else 'warning' if login_attempts > (max_logins * 0.8) else 'normal'
            },
            'failed_logins': {
                'current': failed_logins,
                'limit': max_failed,
                'percentage': round((failed_logins / max_failed) * 100, 1) if max_failed > 0 else 0,
                'status': 'critical' if failed_logins > max_failed else 'warning' if failed_logins > (max_failed * 0.8) else 'normal'
            },
            'monitoring_enabled': NetworkMonitor.get_config('monitoring_enabled') == 'true',
            'auto_threat_detection': NetworkMonitor.get_config('auto_threat_detection') == 'true'
        }
    
    @staticmethod
    def get_metrics_history(metric_type=None, hours=24):
        """Get metrics history for charts"""
        time_threshold = (datetime.now() - timedelta(hours=hours)).isoformat()
        
        if metric_type:
            metrics = query(
                '''SELECT metric_type, metric_value, source_ip, timestamp 
                   FROM network_metrics 
                   WHERE metric_type = ? AND timestamp > ?
                   ORDER BY timestamp DESC
                   LIMIT 100''',
                [metric_type, time_threshold]
            )
        else:
            metrics = query(
                '''SELECT metric_type, COUNT(*) as count, MAX(timestamp) as last_seen
                   FROM network_metrics 
                   WHERE timestamp > ?
                   GROUP BY metric_type''',
                [time_threshold]
            )
        
        return metrics
