"""
Monitoring System - Tracks all attacks, vulnerabilities, and access attempts
Provides real-time dashboard for security monitoring
"""
from flask import Flask, request, jsonify, render_template_string  # type: ignore
from flask_cors import CORS  # type: ignore
from datetime import datetime
import json
from collections import defaultdict
import threading

app = Flask(__name__)
# Enable CORS for all routes to allow cross-origin requests from SCADA server
CORS(app)

# In-memory storage (in production, use database)
logs = []
attack_stats = defaultdict(int)
classification_counts = defaultdict(int)

# Thread lock for thread-safe operations
lock = threading.Lock()

def classify_attack(endpoint, params, result):
    """Classify attack type based on endpoint and parameters"""
    classifications = []
    
    # Authentication attacks
    if 'login' in endpoint or 'auth' in endpoint:
        if result == 'blocked' and 'attempt' in str(params).lower():
            classifications.append('bruteforce')
        if 'sqli' in endpoint.lower() or 'sql' in str(params).lower():
            classifications.append('sqli')
        if result == 'blocked':
            classifications.append('auth_failure')
        else:
            classifications.append('auth_success')
    
    # SQL Injection
    if 'sqli' in endpoint.lower() or any(kw in str(params).lower() for kw in ['union', 'select', "' or", '--']):
        classifications.append('sqli')
    
    # SSRF
    if 'ssrf' in endpoint.lower() or 'url' in str(params).lower():
        if result == 'blocked':
            classifications.append('ssrf_blocked')
        else:
            classifications.append('ssrf_attempt')
    
    # Path Traversal
    if 'path' in endpoint.lower() or 'traversal' in endpoint.lower() or '..' in str(params):
        classifications.append('path_traversal')
    
    # Command Injection
    if 'cmd' in endpoint.lower() or 'command' in endpoint.lower():
        classifications.append('command_injection')
    
    # Modbus attacks
    if 'modbus' in endpoint.lower():
        if 'write' in endpoint.lower():
            if 'critical' in str(params).lower() or '40021' in str(params):
                classifications.append('critical_modbus_write')
            else:
                classifications.append('modbus_write')
        if 'read' in endpoint.lower():
            classifications.append('modbus_read')
    
    # Modbus scan/discovery
    if 'discover' in endpoint.lower() or 'scan' in endpoint.lower():
        classifications.append('modbus_scan')
    
    # Info Disclosure
    if 'leak' in endpoint.lower() or 'diag' in endpoint.lower():
        classifications.append('info_disclosure')
    
    # Session attacks
    if 'session' in endpoint.lower():
        classifications.append('session_attack')
    
    # Default
    if not classifications:
        classifications.append('general')
    
    return classifications

@app.route('/log', methods=['POST'])
def log_event():
    """Receive log events from SCADA servers"""
    try:
        data = request.json
        if not data:
            return jsonify({'status': 'error', 'message': 'No data'}), 400
        
        # Add timestamp if not present
        if 'timestamp' not in data:
            data['timestamp'] = datetime.now().isoformat()
        
        # Classify attack
        # First check if a classification was already provided in the log data
        provided_classification = data.get('classification', '')
        if provided_classification:
            # Use provided classification as primary, but also run auto-classification for additional context
            auto_classifications = classify_attack(
                data.get('endpoint', ''),
                data.get('params', ''),
                data.get('result', 'unknown')
            )
            # Start with provided classification
            classifications = [provided_classification]
            # Add auto-classifications that are different and meaningful
            for auto_class in auto_classifications:
                if auto_class != provided_classification and auto_class not in classifications:
                    # Only add meaningful additional classifications
                    if auto_class in ['sqli', 'auth_failure', 'auth_success', 'ssrf_attempt', 'modbus_scan']:
                        classifications.append(auto_class)
        else:
            # Auto-classify if no classification provided
            classifications = classify_attack(
                data.get('endpoint', ''),
                data.get('params', ''),
                data.get('result', 'unknown')
            )
        data['classifications'] = classifications
        
        # Store log
        with lock:
            logs.append(data)
            
            # Update statistics
            for classification in classifications:
                classification_counts[classification] += 1
            
            attack_stats[data.get('endpoint', 'unknown')] += 1
            
            # Keep only last 1000 logs
            if len(logs) > 1000:
                logs.pop(0)
        
        return jsonify({'status': 'success'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Get recent logs"""
    limit = int(request.args.get('limit', 100))
    classification = request.args.get('classification', None)
    endpoint = request.args.get('endpoint', None)
    
    with lock:
        filtered_logs = logs[-limit:] if limit else logs
        
        if classification:
            filtered_logs = [log for log in filtered_logs if classification in log.get('classifications', [])]
        
        if endpoint:
            filtered_logs = [log for log in filtered_logs if endpoint in log.get('endpoint', '')]
        
        return jsonify({
            'logs': filtered_logs[-limit:],
            'total': len(logs)
        })

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get attack statistics"""
    with lock:
        return jsonify({
            'classification_counts': dict(classification_counts),
            'endpoint_stats': dict(attack_stats),
            'total_logs': len(logs)
        })

@app.route('/api/recent', methods=['GET'])
def get_recent():
    """Get recent attacks"""
    limit = int(request.args.get('limit', 20))
    with lock:
        return jsonify({
            'recent': logs[-limit:][::-1]  # Most recent first
        })

@app.route('/api/clear', methods=['POST'])
def clear_logs():
    """Clear all logs and reset statistics"""
    with lock:
        logs.clear()
        attack_stats.clear()
        classification_counts.clear()
    return jsonify({'status': 'success', 'message': 'All logs and statistics cleared'})

@app.route('/')
def dashboard():
    """Security monitoring dashboard"""
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>SCADA Security Monitor</title>
        <style>
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background: #0a0e17;
                color: #fff;
                margin: 0;
                padding: 20px;
            }
            .container {
                max-width: 1400px;
                margin: 0 auto;
            }
            h1 {
                color: #38bdf8;
                border-bottom: 2px solid #38bdf8;
                padding-bottom: 10px;
            }
            .stats-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 20px;
                margin: 20px 0;
            }
            .stat-card {
                background: rgba(15, 23, 42, 0.8);
                border: 1px solid rgba(56, 189, 248, 0.2);
                border-radius: 8px;
                padding: 20px;
            }
            .stat-card h3 {
                margin: 0 0 10px 0;
                color: #9ca3af;
                font-size: 14px;
            }
            .stat-card .value {
                font-size: 32px;
                font-weight: bold;
                color: #38bdf8;
            }
            .log-table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 20px;
                background: rgba(15, 23, 42, 0.8);
            }
            .log-table th {
                background: rgba(56, 189, 248, 0.2);
                padding: 12px;
                text-align: left;
                border-bottom: 2px solid #38bdf8;
            }
            .log-table td {
                padding: 10px;
                border-bottom: 1px solid rgba(56, 189, 248, 0.1);
            }
            .log-table tr:hover {
                background: rgba(56, 189, 248, 0.1);
            }
            .badge {
                display: inline-block;
                padding: 4px 8px;
                border-radius: 4px;
                font-size: 12px;
                font-weight: bold;
            }
            .badge-blocked { background: #ef4444; color: #fff; }
            .badge-allowed { background: #22c55e; color: #fff; }
            .badge-sqli { background: #f59e0b; color: #fff; }
            .badge-ssrf { background: #8b5cf6; color: #fff; }
            .badge-modbus { background: #ec4899; color: #fff; }
            .badge-bruteforce { background: #dc2626; color: #fff; }
            .refresh-btn {
                background: #38bdf8;
                color: #fff;
                border: none;
                padding: 10px 20px;
                border-radius: 6px;
                cursor: pointer;
                font-size: 14px;
                margin: 10px 0;
            }
            .refresh-btn:hover {
                background: #0ea5e9;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔒 SCADA Security Monitoring Dashboard</h1>
            <button class="refresh-btn" onclick="loadData()">Refresh</button>
            
            <div class="stats-grid" id="stats-grid">
                <!-- Stats will be loaded here -->
            </div>
            
            <h2>Recent Security Events</h2>
            <table class="log-table">
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>Endpoint</th>
                        <th>IP Address</th>
                        <th>Classification</th>
                        <th>Result</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody id="log-body">
                    <!-- Logs will be loaded here -->
                </tbody>
            </table>
        </div>
        
        <script>
            function getBadgeClass(classification) {
                if (classification.includes('sqli')) return 'badge-sqli';
                if (classification.includes('ssrf')) return 'badge-ssrf';
                if (classification.includes('modbus')) return 'badge-modbus';
                if (classification.includes('bruteforce')) return 'badge-bruteforce';
                return 'badge-blocked';
            }
            
            function loadData() {
                // Load stats
                fetch('/api/stats')
                    .then(r => r.json())
                    .then(data => {
                        const grid = document.getElementById('stats-grid');
                        grid.innerHTML = '';
                        
                        // Total logs
                        const totalCard = document.createElement('div');
                        totalCard.className = 'stat-card';
                        totalCard.innerHTML = `
                            <h3>Total Events</h3>
                            <div class="value">${data.total_logs}</div>
                        `;
                        grid.appendChild(totalCard);
                        
                        // Classification counts
                        for (const [classification, count] of Object.entries(data.classification_counts)) {
                            const card = document.createElement('div');
                            card.className = 'stat-card';
                            card.innerHTML = `
                                <h3>${classification.replace('_', ' ').toUpperCase()}</h3>
                                <div class="value">${count}</div>
                            `;
                            grid.appendChild(card);
                        }
                    });
                
                // Load recent logs
                fetch('/api/recent?limit=50')
                    .then(r => r.json())
                    .then(data => {
                        const tbody = document.getElementById('log-body');
                        tbody.innerHTML = '';
                        
                        data.recent.forEach(log => {
                            const row = document.createElement('tr');
                            const classifications = log.classifications || [];
                            const classificationBadges = classifications.map(c => 
                                `<span class="badge ${getBadgeClass(c)}">${c}</span>`
                            ).join(' ');
                            
                            row.innerHTML = `
                                <td>${new Date(log.timestamp).toLocaleString()}</td>
                                <td><code>${log.endpoint}</code></td>
                                <td>${log.ip}</td>
                                <td>${classificationBadges}</td>
                                <td><span class="badge ${log.result === 'allowed' ? 'badge-allowed' : 'badge-blocked'}">${log.result}</span></td>
                                <td><small>${String(log.params).substring(0, 100)}</small></td>
                            `;
                            tbody.appendChild(row);
                        });
                    });
            }
            
            // Auto-refresh every 2 seconds
            setInterval(loadData, 2000);
            loadData();
        </script>
    </body>
    </html>
    '''

if __name__ == '__main__':
    print("=" * 60)
    print("SCADA SECURITY MONITORING SYSTEM")
    print("=" * 60)
    print("Monitoring dashboard: http://localhost:5002")
    print("API endpoint: http://localhost:5002/api/logs")
    print("=" * 60)
    app.run(host='0.0.0.0', port=5002, debug=True)

