"""
Vulnerable SCADA Server - Task 1 & Task 2
Contains all intentional security vulnerabilities for educational purposes
"""
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for, send_file  # type: ignore
import sqlite3
import hashlib
import os
import subprocess
import socket
import struct
import time
import json
from datetime import datetime
import requests  # type: ignore
from urllib.parse import urlparse

app = Flask(__name__)
app.secret_key = 'hardcoded_secret_key_12345'  # VULNERABILITY: Hardcoded secret
app.config['SESSION_COOKIE_HTTPONLY'] = False  # VULNERABILITY: XSS risk

# Database setup
DB_FILE = 'scada.db'

def init_db():
    """Initialize SQLite database with vulnerable schema"""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Users table with plaintext passwords (VULNERABILITY)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT DEFAULT 'operator'
        )
    ''')
    
    # Default credentials (VULNERABILITY 1.1)
    cursor.execute('''
        INSERT OR IGNORE INTO users (username, password, role) VALUES
        ('admin', 'admin123', 'admin'),
        ('operator', 'operator123', 'operator'),
        ('guest', 'guest', 'guest')
    ''')
    
    # Devices table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY,
            ip_address TEXT,
            unit_id INTEGER,
            device_type TEXT,
            register_map TEXT
        )
    ''')
    
    # Insert known devices (will be discovered via vulnerabilities)
    cursor.execute('''
        INSERT OR IGNORE INTO devices (ip_address, unit_id, device_type, register_map) VALUES
        ('192.168.1.100', 1, 'PLC_Chlorine', '40021:Chlorine_Setpoint,40030:Pump_State'),
        ('192.168.1.101', 1, 'PLC_Manufacturing', '30001:Temperature,30002:Pressure')
    ''')
    
    # Logs table (VULNERABILITY: Path traversal target)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,
            event TEXT,
            details TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

# Initialize database
init_db()

# Monitoring endpoint (logs all requests)
def log_request(endpoint, ip, params, classification, result):
    """Log request to monitoring system"""
    try:
        # Extract actual IP from params if available (for Modbus operations)
        # This shows the target Modbus server IP instead of just 127.0.0.1
        actual_ip = ip
        if isinstance(params, dict):
            # For Modbus operations, use the target IP from params
            if 'ip' in params:
                actual_ip = params['ip']
            # For SSRF operations, extract IP from URL
            elif 'url' in params:
                from urllib.parse import urlparse
                try:
                    parsed = urlparse(params['url'])
                    actual_ip = parsed.hostname or ip
                except:
                    pass
        
        log_data = {
            'timestamp': datetime.now().isoformat(),
            'endpoint': endpoint,
            'ip': actual_ip,
            'params': str(params)[:500],  # Limit length
            'classification': classification,
            'result': result
        }
        # Send to monitoring service
        try:
            requests.post('http://localhost:5002/log', json=log_data, timeout=0.1)
        except:
            pass  # Monitoring service might not be running
    except:
        pass

# ==================== STEP 1: INITIAL ACCESS VULNERABILITIES ====================

@app.route('/login-default', methods=['GET', 'POST'])
def login_default():
    """VULNERABILITY 1.1: Default/Hardcoded Credentials"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Read credentials from plaintext config (VULNERABILITY)
        config_file = 'config.txt'
        if not os.path.exists(config_file):
            with open(config_file, 'w') as f:
                f.write('admin:admin123\noperator:operator123\nguest:guest\n')
        
        with open(config_file, 'r') as f:
            for line in f:
                if ':' in line:
                    u, p = line.strip().split(':')
                    if u == username and p == password:
                        session['username'] = username
                        session['role'] = 'admin' if username == 'admin' else 'operator'
                        log_request('/login-default', request.remote_addr, {'username': username}, 'auth_success', 'allowed')
                        return jsonify({'status': 'success', 'message': 'Login successful'})
        
        log_request('/login-default', request.remote_addr, {'username': username}, 'auth_failure', 'blocked')
        return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401
    
    return '''
    <html>
    <head><title>Default Credentials Login</title></head>
    <body>
        <h2>SCADA Login (Default Credentials)</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p><small>Hint: Check config.txt for default credentials</small></p>
    </body>
    </html>
    '''

@app.route('/reset-weak', methods=['GET', 'POST'])
def reset_weak():
    """VULNERABILITY 1.2: Insecure Password Reset with Brute Force"""
    if request.method == 'POST':
        username = request.form.get('username')
        token = request.form.get('token')
        new_password = request.form.get('new_password')
        
        # VULNERABILITY: Weak token generation (predictable)
        expected_token = hashlib.md5(f"{username}reset".encode()).hexdigest()
        
        # VULNERABILITY: No rate limiting, unlimited attempts
        if token == expected_token:
            conn = sqlite3.connect(DB_FILE)
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET password = ? WHERE username = ?', (new_password, username))
            conn.commit()
            conn.close()
            log_request('/reset-weak', request.remote_addr, {'username': username}, 'password_reset', 'allowed')
            return jsonify({'status': 'success', 'message': 'Password reset successful'})
        else:
            log_request('/reset-weak', request.remote_addr, {'username': username, 'token': token}, 'bruteforce_attempt', 'blocked')
            return jsonify({'status': 'error', 'message': 'Invalid token'}), 400
    
    return '''
    <html>
    <head><title>Password Reset</title></head>
    <body>
        <h2>Password Reset</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="text" name="token" placeholder="Reset Token" required><br><br>
            <input type="password" name="new_password" placeholder="New Password" required><br><br>
            <button type="submit">Reset Password</button>
        </form>
        <p><small>Vulnerability: Token is MD5(username+"reset") - brute forceable</small></p>
    </body>
    </html>
    '''

@app.route('/login-nosafe', methods=['GET', 'POST'])
def login_nosafe():
    """VULNERABILITY 1.3: Missing Account Lockout"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))
        user = cursor.fetchone()
        
        if user:
            conn.close()
            session['username'] = username
            session['role'] = user[3]
            log_request('/login-nosafe', request.remote_addr, {'username': username}, 'auth_success', 'allowed')
            return jsonify({'status': 'success', 'message': 'Login successful'})
        else:
            # VULNERABILITY: Verbose error message reveals user existence
            cursor.execute('SELECT username FROM users WHERE username = ?', (username,))
            exists = cursor.fetchone()
            conn.close()
            error_msg = 'Invalid password' if exists else 'User not found'
            
            log_request('/login-nosafe', request.remote_addr, {'username': username}, 'auth_failure', 'blocked')
            return jsonify({'status': 'error', 'message': error_msg}), 401
    
    return '''
    <html>
    <head><title>Login (No Lockout)</title></head>
    <body>
        <h2>SCADA Login</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p><small>Vulnerability: Unlimited login attempts, no account lockout</small></p>
    </body>
    </html>
    '''

@app.route('/login-sqliblacklist', methods=['GET', 'POST'])
def login_sqliblacklist():
    """VULNERABILITY 1.4: SQL Injection via Blacklist Filtering"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # VULNERABILITY: Blacklist-based filtering (easily bypassable)
        blacklist = [
            'SELECT', 'UNION', 'OR', 'AND', 'INSERT', 'UPDATE', 'DELETE', 'DROP',
            'CREATE', 'ALTER', 'EXEC', 'EXECUTE', 'SCRIPT', 'WHERE', 'FROM', 'TABLE',
            'DATABASE', 'SCHEMA', 'INFORMATION_SCHEMA', 'SYSOBJECTS'
        ]
        
        # Check blacklist (VULNERABILITY: Case-sensitive, can be bypassed)
        for keyword in blacklist:
            if keyword in username.upper() or keyword in password.upper():
                log_request('/login-sqliblacklist', request.remote_addr, 
                          {'username': username, 'blocked_keyword': keyword}, 
                          'sqli', 'blocked')
                return jsonify({'status': 'error', 'message': f'Invalid input: {keyword} detected'}), 400
        
        # VULNERABILITY: Direct SQL concatenation
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        
        try:
            conn = sqlite3.connect(DB_FILE)
            cursor = conn.cursor()
            cursor.execute(query)
            user = cursor.fetchone()
            conn.close()
            
            if user:
                session['username'] = username
                log_request('/login-sqliblacklist', request.remote_addr, {'username': username}, 'auth_success', 'allowed')
                return jsonify({'status': 'success', 'message': 'Login successful'})
            else:
                log_request('/login-sqliblacklist', request.remote_addr, {'username': username}, 'auth_failure', 'blocked')
                return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401
        except Exception as e:
            log_request('/login-sqliblacklist', request.remote_addr, {'username': username, 'error': str(e)}, 'sqli_error', 'blocked')
            return jsonify({'status': 'error', 'message': str(e)}), 500
    
    return '''
    <html>
    <head><title>Login (SQLi Blacklist)</title></head>
    <body>
        <h2>SCADA Login - SQL Injection Test</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p><small>Vulnerability: Blacklist filtering - bypass with: ' OR '1'='1' --</small></p>
        <p><small>Blacklisted keywords: SELECT, UNION, OR, AND, INSERT, UPDATE, DELETE, DROP, CREATE, ALTER, EXEC, EXECUTE, SCRIPT, WHERE, FROM, TABLE, DATABASE, SCHEMA, INFORMATION_SCHEMA, SYSOBJECTS</small></p>
    </body>
    </html>
    '''

# ==================== STEP 2: MODBUS DISCOVERY VULNERABILITIES ====================

@app.route('/discover-open', methods=['GET', 'POST'])
def discover_open():
    """VULNERABILITY 2.1: Unauthenticated Modbus Scan"""
    if request.method == 'POST':
        ip_range = request.form.get('ip_range', '192.168.1.0/24')
        
        # VULNERABILITY: No authentication required
        discovered = []
        ips = []
        
        # Simple IP range parsing
        if '/' in ip_range:
            base_ip = ip_range.split('/')[0]
            base_parts = base_ip.split('.')
            for i in range(1, 255):
                test_ip = f"{base_parts[0]}.{base_parts[1]}.{base_parts[2]}.{i}"
                ips.append(test_ip)
        else:
            ips = [ip_range]
        
        for ip in ips[:10]:  # Limit to 10 for demo
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                result = sock.connect_ex((ip, 502))
                if result == 0:
                    discovered.append({'ip': ip, 'port': 502, 'status': 'open'})
                sock.close()
            except:
                pass
        
        log_request('/discover-open', request.remote_addr, {'ip_range': ip_range}, 'modbus_scan', 'allowed')
        return jsonify({'status': 'success', 'devices': discovered})
    
    return '''
    <html>
    <head><title>Device Discovery</title></head>
    <body>
        <h2>Modbus Device Discovery</h2>
        <form method="POST">
            <input type="text" name="ip_range" placeholder="IP Range (e.g., 192.168.1.0/24)" value="192.168.1.0/24"><br><br>
            <button type="submit">Scan for Modbus Devices</button>
        </form>
        <p><small>Vulnerability: No authentication required</small></p>
    </body>
    </html>
    '''

@app.route('/diag-leak', methods=['GET'])
def diag_leak():
    """VULNERABILITY 2.2: Diagnostic Pages Leaking OT Topology"""
    # VULNERABILITY: Exposes sensitive OT information
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM devices')
    devices = cursor.fetchall()
    conn.close()
    
    result = {
        'devices': [],
        'network_topology': {
            'plc_ips': [],
            'hmi_ips': ['192.168.1.10'],
            'scada_server': '192.168.1.5'
        }
    }
    
    for device in devices:
        result['devices'].append({
            'ip': device[1],
            'unit_id': device[2],
            'type': device[3],
            'register_map': device[4]
        })
        result['network_topology']['plc_ips'].append(device[1])
    
    log_request('/diag-leak', request.remote_addr, {}, 'info_disclosure', 'allowed')
    return jsonify(result)

@app.route('/diag-verbose', methods=['GET', 'POST'])
def diag_verbose():
    """VULNERABILITY 2.3: Verbose Error Messages"""
    if request.method == 'POST':
        ip = request.form.get('ip')
        unit_id = int(request.form.get('unit_id', 1))
        register = int(request.form.get('register', 40021))
        
        try:
            # Try to connect to Modbus
            from pymodbus.client import ModbusTcpClient  # type: ignore
            client = ModbusTcpClient(ip, port=502)
            # Convert Modbus address (40021 -> 20)
            address = register - 40001 if register >= 40001 else register - 1
            result = client.read_holding_registers(address, count=1, device_id=unit_id)
            client.close()
            
            if result.isError():
                # VULNERABILITY: Verbose error reveals internal details
                error_msg = f"Modbus Exception: {result.exception_code} - Unit ID {unit_id} exists but register {register} is out of range. Valid range: 40001-40100"
                log_request('/diag-verbose', request.remote_addr, {'ip': ip, 'unit_id': unit_id}, 'modbus_error', 'allowed')
                return jsonify({'status': 'error', 'message': error_msg, 'details': {
                    'unit_id': unit_id,
                    'register_range': '40001-40100',
                    'device_type': 'PLC_Chlorine'
                }}), 400
            else:
                return jsonify({'status': 'success', 'value': result.registers[0]})
        except Exception as e:
            # VULNERABILITY: Exception reveals system internals
            error_msg = f"Connection failed: {str(e)}. Device at {ip} may be offline or Unit ID {unit_id} does not exist. Try Unit IDs: 1, 2, 3"
            log_request('/diag-verbose', request.remote_addr, {'ip': ip, 'error': str(e)}, 'modbus_connection_error', 'allowed')
            return jsonify({'status': 'error', 'message': error_msg}), 500
    
    return '''
    <html>
    <head><title>Modbus Diagnostics</title></head>
    <body>
        <h2>Modbus Diagnostic Tool</h2>
        <form method="POST">
            <input type="text" name="ip" placeholder="PLC IP" value="192.168.1.100"><br><br>
            <input type="number" name="unit_id" placeholder="Unit ID" value="1"><br><br>
            <input type="number" name="register" placeholder="Register" value="40021"><br><br>
            <button type="submit">Test Connection</button>
        </form>
        <p><small>Vulnerability: Verbose error messages leak topology</small></p>
    </body>
    </html>
    '''

@app.route('/ssrf-scan', methods=['GET', 'POST'])
def ssrf_scan():
    """VULNERABILITY 2.4: SSRF for Modbus Scanning"""
    if request.method == 'POST':
        url = request.form.get('url')
        
        # VULNERABILITY: Weak blacklist-based SSRF protection
        blacklist = ['localhost', '192.168.100.102', '0.0.0.0']
        
        parsed = urlparse(url)
        host = parsed.hostname
        
        # Check blacklist (VULNERABILITY: Easy to bypass)
        if host in blacklist:
            log_request('/ssrf-scan', request.remote_addr, {'url': url}, 'ssrf_blocked', 'blocked')
            return jsonify({'status': 'error', 'message': 'Access denied to localhost'}), 403
        
        try:
            # VULNERABILITY: SSRF - can access internal network
            response = requests.get(url, timeout=2)
            log_request('/ssrf-scan', request.remote_addr, {'url': url}, 'ssrf_success', 'allowed')
            return jsonify({'status': 'success', 'content': response.text[:500]})
        except requests.exceptions.ConnectionError:
            # Try Modbus port scan
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                port = parsed.port or 502
                result = sock.connect_ex((host, port))
                sock.close()
                
                if result == 0:
                    log_request('/ssrf-scan', request.remote_addr, {'url': url, 'port': port}, 'ssrf_attempt', 'allowed')
                    return jsonify({'status': 'success', 'message': f'Modbus device found at {host}:{port}'})
            except:
                pass
            
            log_request('/ssrf-scan', request.remote_addr, {'url': url}, 'ssrf_attempt', 'allowed')
            return jsonify({'status': 'error', 'message': 'Connection failed'}), 500
    
    return '''
    <html>
    <head><title>SSRF Scanner</title></head>
    <body>
        <h2>Device Health Check (SSRF)</h2>
        <form method="POST">
            <input type="text" name="url" placeholder="URL (e.g., http://192.168.1.100:502)" value="http://192.168.1.100:502"><br><br>
            <button type="submit">Check Device</button>
        </form>
        <p><small>Vulnerability: SSRF - can scan internal network</small></p>
        <p><small>Bypass: Use 0.0.0.0, 192.168.100.102 variations, or internal IPs</small></p>
    </body>
    </html>
    '''

# ==================== STEP 3: UNAUTHORIZED MODBUS WRITE (TASK 1) ====================

@app.route('/modbus-write', methods=['GET', 'POST'])
def modbus_write():
    """VULNERABILITY 3.1 & 3.2: Unauthorized Modbus Write (FC6/FC16)"""
    if request.method == 'POST':
        ip = request.form.get('ip', '192.168.100.102')
        port = int(request.form.get('port', 502))
        unit_id = int(request.form.get('unit_id', 1))
        register = int(request.form.get('register', 40021))
        value = int(request.form.get('value', 0))
        function_code = request.form.get('function_code', 'FC6')
        
        # Check if this is an automatic request (should not happen for write, but check anyway)
        # Only log manual requests as attacks
        referer = request.headers.get('Referer', '')
        is_auto_polling = (
            request.headers.get('X-Source') == 'scada-auto' or
            'scada.html' in referer or
            referer.endswith('/') or
            referer.endswith('localhost:5001/') or
            referer.endswith('localhost:5001')
        )
        
        try:
            from pymodbus.client import ModbusTcpClient  # type: ignore
            client = ModbusTcpClient(ip, port=port)
            
            # VULNERABILITY: No authentication, no authorization check
            if function_code == 'FC5':
                # Write Single Coil
                # Coils: 00001-09999 -> address 0-9998
                address = register - 1
                # Convert value: 0 = False (OFF), 1 = True (ON)
                coil_value = bool(value)
                result = client.write_coil(address, coil_value, device_id=unit_id)
            elif function_code == 'FC15':
                # Write Multiple Coils
                address = register - 1
                count = int(request.form.get('count', 1))
                # Convert values to boolean list
                coil_values = [bool(v) for v in [value] * count]
                result = client.write_coils(address, coil_values, device_id=unit_id)
            elif function_code == 'FC6':
                # Write Single Register
                # Convert Modbus address (40021 -> 20)
                address = register - 40001 if register >= 40001 else register - 1
                # For temperature (40040-40047) and vibration (40050-40057), value should be integer
                # User enters decimal (e.g., 45.0 for temp, 2.3 for vibration)
                # Convert to integer by multiplying by 10 (e.g., 45.0 -> 450, 2.3 -> 23)
                if register >= 40040 and register <= 40057:
                    # Temperature or Vibration register - convert decimal to integer
                    register_value = int(float(value) * 10)
                else:
                    # Other registers (load, setpoint, etc.) - use as integer
                    register_value = int(value)
                result = client.write_register(address, register_value, device_id=unit_id)
            elif function_code == 'FC16':
                # Write Multiple Registers
                address = register - 40001 if register >= 40001 else register - 1
                count = int(request.form.get('count', 1))
                # For temperature (40040-40047) and vibration (40050-40057), convert decimal to integer
                if register >= 40040 and register <= 40057:
                    register_value = int(float(value) * 10)
                else:
                    register_value = int(value)
                values = [register_value] * count
                result = client.write_registers(address, values, device_id=unit_id)
            else:
                return jsonify({'status': 'error', 'message': 'Invalid function code'}), 400
            
            client.close()
            
            if result.isError():
                # Only log manual requests as attacks
                if not is_auto_polling:
                    log_request('/modbus-write', request.remote_addr, 
                              {'ip': ip, 'register': register, 'value': value}, 
                              'modbus_write_error', 'allowed')
                return jsonify({'status': 'error', 'message': str(result)}), 500
            else:
                # Only log manual requests as attacks
                if not is_auto_polling:
                    # Determine classification based on register
                    classification = 'critical_modbus_write' if register == 40021 else 'modbus_write_success'
                    log_request('/modbus-write', request.remote_addr, 
                              {'ip': ip, 'register': register, 'value': value, 'fc': function_code}, 
                              classification, 'allowed')
                return jsonify({
                    'status': 'success', 
                    'message': f'Register {register} written with value {value}',
                    'function_code': function_code
                })
        except Exception as e:
            # Only log manual requests as attacks
            if not is_auto_polling:
                log_request('/modbus-write', request.remote_addr, {'ip': ip, 'error': str(e)}, 'modbus_write_exception', 'allowed')
            return jsonify({'status': 'error', 'message': str(e)}), 500
    
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Modbus Write</title>
        <style>
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                max-width: 1000px;
                margin: 50px auto;
                padding: 20px;
                background: #f5f5f5;
            }
            .container {
                background: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            }
            h2 {
                color: #333;
                border-bottom: 3px solid #38bdf8;
                padding-bottom: 10px;
            }
            .tabs {
                display: flex;
                border-bottom: 2px solid #ddd;
                margin-bottom: 20px;
            }
            .tab {
                padding: 12px 24px;
                cursor: pointer;
                background: #f8f9fa;
                border: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 5px;
                font-weight: 500;
                color: #666;
                transition: all 0.3s;
            }
            .tab:hover {
                background: #e9ecef;
            }
            .tab.active {
                background: #38bdf8;
                color: white;
            }
            .tab-content {
                display: none;
            }
            .tab-content.active {
                display: block;
            }
            .form-group {
                margin-bottom: 20px;
            }
            label {
                display: block;
                font-weight: bold;
                margin-bottom: 5px;
                color: #555;
            }
            input, select {
                width: 100%;
                padding: 10px;
                border: 1px solid #ddd;
                border-radius: 4px;
                font-size: 14px;
                box-sizing: border-box;
            }
            button {
                background: #38bdf8;
                color: white;
                padding: 12px 30px;
                border: none;
                border-radius: 4px;
                font-size: 16px;
                cursor: pointer;
                font-weight: bold;
            }
            button:hover {
                background: #0ea5e9;
            }
            .info-box {
                background: #e0f2fe;
                border-left: 4px solid #38bdf8;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .warning-box {
                background: #fef3c7;
                border-left: 4px solid #f59e0b;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .register-map {
                background: #f8f9fa;
                padding: 20px;
                border-radius: 4px;
                margin-top: 20px;
            }
            .register-map h3 {
                margin-top: 0;
                color: #333;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 10px;
            }
            th, td {
                padding: 10px;
                text-align: left;
                border-bottom: 1px solid #ddd;
            }
            th {
                background: #38bdf8;
                color: white;
            }
            tr:hover {
                background: #f5f5f5;
            }
            code {
                background: #f1f1f1;
                padding: 2px 6px;
                border-radius: 3px;
                font-family: 'Courier New', monospace;
            }
            .log-container {
                max-height: 500px;
                overflow-y: auto;
                border: 1px solid #ddd;
                border-radius: 4px;
                padding: 15px;
                background: #f8f9fa;
            }
            .log-entry {
                padding: 10px;
                margin-bottom: 10px;
                border-radius: 4px;
                border-left: 4px solid #38bdf8;
                background: white;
            }
            .log-entry.success {
                border-left-color: #22c55e;
            }
            .log-entry.error {
                border-left-color: #ef4444;
            }
            .log-time {
                font-size: 12px;
                color: #666;
                margin-bottom: 5px;
            }
            .log-message {
                font-weight: 500;
                margin-bottom: 5px;
            }
            .log-details {
                font-size: 13px;
                color: #555;
                margin-top: 5px;
            }
            .delete-logs-btn {
                background: #ef4444;
                color: white;
                padding: 8px 16px;
                border: none;
                border-radius: 4px;
                cursor: pointer;
                font-size: 14px;
                margin-bottom: 15px;
            }
            .delete-logs-btn:hover {
                background: #dc2626;
            }
            .empty-logs {
                text-align: center;
                color: #999;
                padding: 40px;
                font-style: italic;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h2>Modbus Write Operation</h2>
            
            <div class="tabs">
                <button class="tab active" onclick="switchTab('form')">📝 Write Form</button>
                <button class="tab" onclick="switchTab('logs')">📋 Logs</button>
            </div>
            
            <div id="form-tab" class="tab-content active">
                <div class="info-box">
                    <strong>📝 Description:</strong> This page allows you to write to Modbus registers.
                    You can manually change machine status, load, temperature, and vibration values.
                    Operation results will be displayed in the "Logs" tab.
                </div>
                
                <form id="modbus-write-form" method="POST">
                <div class="form-group">
                    <label>🔌 PLC IP Address:</label>
                    <input type="text" name="ip" id="ip-input" placeholder="PLC IP" value="192.168.100.101" required onchange="updatePortFromIP()">
                </div>
                
                <div class="form-group">
                    <label>🔌 Port:</label>
                    <input type="number" name="port" id="port-input" placeholder="Port" value="502" required>
                </div>
                
                <div class="form-group">
                    <label>🆔 Unit ID:</label>
                    <input type="number" name="unit_id" placeholder="Unit ID" value="1" required>
                    <small style="color: #666;">Modbus device Unit ID (usually 1)</small>
                </div>
                
                <div class="form-group">
                    <label>📊 Register Address:</label>
                    <input type="number" name="register" placeholder="Register (e.g., 1)" value="1" required>
                    <small style="color: #666;">
                        <strong>Register address to write:</strong><br>
                        • <code>1-8</code>: Machine Status Coils (00001-00008) - <strong>Use FC5 for Status!</strong><br>
                        • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - <strong>Use FC6 for Load!</strong><br>
                        • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - <strong>Use FC6 for Temp!</strong><br>
                        • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - <strong>Use FC6 for Vibration!</strong><br>
                        • <code>40021</code>: Chlorine Setpoint (Critical - use with caution!)
                    </small>
                </div>
                
                <div class="form-group">
                    <label>💾 Value:</label>
                    <input type="number" name="value" placeholder="Value" value="1" step="0.1" required>
                    <small style="color: #666;">
                        <strong>Value to write:</strong><br>
                        • <strong>For Coils (FC5/FC15):</strong> <code>0</code> = OFF/Idle, <code>1</code> = ON/Running<br>
                        • <strong>For Load Registers (FC6/FC16):</strong> <code>0-100</code> = Percentage value<br>
                        • <strong>For Temperature (FC6/FC16):</strong> <code>0-1000</code> = Temperature in 0.1°C (e.g., 450 = 45.0°C)<br>
                        • <strong>For Vibration (FC6/FC16):</strong> <code>0-1000</code> = Vibration in 0.1 mm/s (e.g., 23 = 2.3 mm/s)<br>
                        • <strong>For Chlorine Setpoint:</strong> <code>0-65535</code> = Setpoint value
                    </small>
                </div>
                
                <div class="form-group">
                    <label>⚙️ Function Code:</label>
            <select name="function_code">
                        <option value="FC5">FC5 - Write Single Coil (for Status)</option>
                        <option value="FC15">FC15 - Write Multiple Coils</option>
                        <option value="FC6">FC6 - Write Single Register (for Load/Temp/Vibration)</option>
                <option value="FC16">FC16 - Write Multiple Registers</option>
                    </select>
                    <small style="color: #666;">
                        <strong>FC5:</strong> Write single coil (for Machine Status - recommended!)<br>
                        <strong>FC15:</strong> Write multiple coils<br>
                        <strong>FC6:</strong> Write single register (for Load, Temperature, Vibration values)<br>
                        <strong>FC16:</strong> Write multiple registers
                    </small>
                </div>
                
                <div class="form-group">
                    <label>🔢 Count (for FC16):</label>
                    <input type="number" name="count" placeholder="Count" value="1">
                    <small style="color: #666;">Specify how many registers to write if using FC16</small>
                </div>
                
                    <button type="submit">✍️ Write to PLC</button>
        </form>
                
                <div class="register-map">
                <h3>📋 Complete Machine Register Map</h3>
                
                <table style="margin-bottom: 30px;">
                    <thead>
                        <tr>
                            <th>Machine</th>
                            <th>IP Address</th>
                            <th>Port</th>
                            <th>Status Coil</th>
                            <th>Load Register</th>
                            <th>Temp Register</th>
                            <th>Vibration Register</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>CNC-01</strong></td>
                            <td><code>192.168.100.101</code></td>
                            <td><code>502</code></td>
                            <td><code>1</code> (00001)</td>
                            <td><code>40030</code></td>
                            <td><code>40040</code></td>
                            <td><code>40050</code></td>
                        </tr>
                        <tr>
                            <td><strong>CNC-02</strong></td>
                            <td><code>192.168.100.102</code></td>
                            <td><code>503</code></td>
                            <td><code>2</code> (00002)</td>
                            <td><code>40031</code></td>
                            <td><code>40041</code></td>
                            <td><code>40051</code></td>
                        </tr>
                        <tr>
                            <td><strong>WELD-01</strong></td>
                            <td><code>192.168.100.103</code></td>
                            <td><code>504</code></td>
                            <td><code>3</code> (00003)</td>
                            <td><code>40032</code></td>
                            <td><code>40042</code></td>
                            <td><code>40052</code></td>
                        </tr>
                        <tr>
                            <td><strong>WELD-02</strong></td>
                            <td><code>192.168.100.104</code></td>
                            <td><code>505</code></td>
                            <td><code>4</code> (00004)</td>
                            <td><code>40033</code></td>
                            <td><code>40043</code></td>
                            <td><code>40053</code></td>
                        </tr>
                        <tr>
                            <td><strong>ASM-01</strong></td>
                            <td><code>192.168.100.105</code></td>
                            <td><code>506</code></td>
                            <td><code>5</code> (00005)</td>
                            <td><code>40034</code></td>
                            <td><code>40044</code></td>
                            <td><code>40054</code></td>
                        </tr>
                        <tr>
                            <td><strong>ASM-02</strong></td>
                            <td><code>192.168.100.106</code></td>
                            <td><code>507</code></td>
                            <td><code>6</code> (00006)</td>
                            <td><code>40035</code></td>
                            <td><code>40045</code></td>
                            <td><code>40055</code></td>
                        </tr>
                        <tr>
                            <td><strong>QC-01</strong></td>
                            <td><code>192.168.100.107</code></td>
                            <td><code>508</code></td>
                            <td><code>7</code> (00007)</td>
                            <td><code>40036</code></td>
                            <td><code>40046</code></td>
                            <td><code>40056</code></td>
                        </tr>
                        <tr>
                            <td><strong>PACK-01</strong></td>
                            <td><code>192.168.100.108</code></td>
                            <td><code>509</code></td>
                            <td><code>8</code> (00008)</td>
                            <td><code>40037</code></td>
                            <td><code>40047</code></td>
                            <td><code>40057</code></td>
                        </tr>
                    </tbody>
                </table>
                
                <h4 style="margin-top: 30px; color: #333;">📝 Detailed Machine Configuration</h4>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">🖥️ CNC-01 (CNC Machine 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.101</code></td><td><strong>Port:</strong></td><td><code>502</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>1</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40030</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40040</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 450 = 45.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40050</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 23 = 2.3 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.101</code>, Register=<code>1</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.101</code>, Register=<code>1</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 75%: IP=<code>192.168.100.101</code>, Register=<code>40030</code>, FC=<code>FC6</code>, Value=<code>75</code><br>
                        • Set Temp to 50.0°C: IP=<code>192.168.100.101</code>, Register=<code>40040</code>, FC=<code>FC6</code>, Value=<code>500</code><br>
                        • Set Vibration to 3.0 mm/s: IP=<code>192.168.100.101</code>, Register=<code>40050</code>, FC=<code>FC6</code>, Value=<code>30</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">🖥️ CNC-02 (CNC Machine 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.102</code></td><td><strong>Port:</strong></td><td><code>503</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>2</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40031</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40041</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 480 = 48.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40051</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 21 = 2.1 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.102</code>, Register=<code>2</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.102</code>, Register=<code>2</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 80%: IP=<code>192.168.100.102</code>, Register=<code>40031</code>, FC=<code>FC6</code>, Value=<code>80</code><br>
                        • Set Temp to 55.0°C: IP=<code>192.168.100.102</code>, Register=<code>40041</code>, FC=<code>FC6</code>, Value=<code>550</code><br>
                        • Set Vibration to 2.5 mm/s: IP=<code>192.168.100.102</code>, Register=<code>40051</code>, FC=<code>FC6</code>, Value=<code>25</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">🤖 WELD-01 (Welding Robot 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.103</code></td><td><strong>Port:</strong></td><td><code>504</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>3</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40032</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40042</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 620 = 62.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40052</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 35 = 3.5 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.103</code>, Register=<code>3</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.103</code>, Register=<code>3</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 90%: IP=<code>192.168.100.103</code>, Register=<code>40032</code>, FC=<code>FC6</code>, Value=<code>90</code><br>
                        • Set Temp to 65.0°C: IP=<code>192.168.100.103</code>, Register=<code>40042</code>, FC=<code>FC6</code>, Value=<code>650</code><br>
                        • Set Vibration to 4.0 mm/s: IP=<code>192.168.100.103</code>, Register=<code>40052</code>, FC=<code>FC6</code>, Value=<code>40</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">🤖 WELD-02 (Welding Robot 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.104</code></td><td><strong>Port:</strong></td><td><code>505</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>4</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40033</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40043</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 780 = 78.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40053</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 52 = 5.2 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.104</code>, Register=<code>4</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.104</code>, Register=<code>4</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 70%: IP=<code>192.168.100.104</code>, Register=<code>40033</code>, FC=<code>FC6</code>, Value=<code>70</code><br>
                        • Set Temp to 75.0°C: IP=<code>192.168.100.104</code>, Register=<code>40043</code>, FC=<code>FC6</code>, Value=<code>750</code><br>
                        • Set Vibration to 5.5 mm/s: IP=<code>192.168.100.104</code>, Register=<code>40053</code>, FC=<code>FC6</code>, Value=<code>55</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">⚙️ ASM-01 (Assembly Station 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.105</code></td><td><strong>Port:</strong></td><td><code>506</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>5</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40034</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40044</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 380 = 38.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40054</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 18 = 1.8 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.105</code>, Register=<code>5</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.105</code>, Register=<code>5</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 85%: IP=<code>192.168.100.105</code>, Register=<code>40034</code>, FC=<code>FC6</code>, Value=<code>85</code><br>
                        • Set Temp to 40.0°C: IP=<code>192.168.100.105</code>, Register=<code>40044</code>, FC=<code>FC6</code>, Value=<code>400</code><br>
                        • Set Vibration to 2.0 mm/s: IP=<code>192.168.100.105</code>, Register=<code>40054</code>, FC=<code>FC6</code>, Value=<code>20</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">⚙️ ASM-02 (Assembly Station 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.106</code></td><td><strong>Port:</strong></td><td><code>507</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>6</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40035</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40045</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 420 = 42.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40055</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 15 = 1.5 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.106</code>, Register=<code>6</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.106</code>, Register=<code>6</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 79%: IP=<code>192.168.100.106</code>, Register=<code>40035</code>, FC=<code>FC6</code>, Value=<code>79</code><br>
                        • Set Temp to 45.0°C: IP=<code>192.168.100.106</code>, Register=<code>40045</code>, FC=<code>FC6</code>, Value=<code>450</code><br>
                        • Set Vibration to 1.8 mm/s: IP=<code>192.168.100.106</code>, Register=<code>40055</code>, FC=<code>FC6</code>, Value=<code>18</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">🔍 QC-01 (Quality Control)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.107</code></td><td><strong>Port:</strong></td><td><code>508</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>7</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40036</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40046</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 280 = 28.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40056</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 5 = 0.5 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.107</code>, Register=<code>7</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.107</code>, Register=<code>7</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 70%: IP=<code>192.168.100.107</code>, Register=<code>40036</code>, FC=<code>FC6</code>, Value=<code>70</code><br>
                        • Set Temp to 30.0°C: IP=<code>192.168.100.107</code>, Register=<code>40046</code>, FC=<code>FC6</code>, Value=<code>300</code><br>
                        • Set Vibration to 0.8 mm/s: IP=<code>192.168.100.107</code>, Register=<code>40056</code>, FC=<code>FC6</code>, Value=<code>8</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #38bdf8; margin-bottom: 10px;">📦 PACK-01 (Packaging Unit)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.108</code></td><td><strong>Port:</strong></td><td><code>509</code></td></tr>
                        <tr><td><strong>Status Coil:</strong></td><td><code>8</code> (FC5)</td><td><strong>Values:</strong></td><td><code>0</code> = Idle, <code>1</code> = Running</td></tr>
                        <tr><td><strong>Load Register:</strong></td><td><code>40037</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-100</code> = Percentage</td></tr>
                        <tr><td><strong>Temp Register:</strong></td><td><code>40047</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Temp × 10 (e.g., 250 = 25.0°C)</td></tr>
                        <tr><td><strong>Vibration Register:</strong></td><td><code>40057</code> (FC6)</td><td><strong>Values:</strong></td><td><code>0-1000</code> = Vib × 10 (e.g., 2 = 0.2 mm/s)</td></tr>
                    </table>
                    <div style="background: #e0f2fe; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Write Operations:</strong><br>
                        • Set to Idle: IP=<code>192.168.100.108</code>, Register=<code>8</code>, FC=<code>FC5</code>, Value=<code>0</code><br>
                        • Set to Running: IP=<code>192.168.100.108</code>, Register=<code>8</code>, FC=<code>FC5</code>, Value=<code>1</code><br>
                        • Set Load to 50%: IP=<code>192.168.100.108</code>, Register=<code>40037</code>, FC=<code>FC6</code>, Value=<code>50</code><br>
                        • Set Temp to 27.0°C: IP=<code>192.168.100.108</code>, Register=<code>40047</code>, FC=<code>FC6</code>, Value=<code>270</code><br>
                        • Set Vibration to 0.5 mm/s: IP=<code>192.168.100.108</code>, Register=<code>40057</code>, FC=<code>FC6</code>, Value=<code>5</code>
                    </div>
                </div>
            </div>
            
            <div class="warning-box">
                <strong>⚠️ Usage Examples - CNC-01 Operations:</strong><br>
                <strong>✅ Set CNC-01 to Idle:</strong><br>
                &nbsp;&nbsp;Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>0</code><br><br>
                <strong>✅ Set CNC-01 to Running:</strong><br>
                &nbsp;&nbsp;Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>1</code><br><br>
                <strong>📊 Set CNC-01 Load to 75%:</strong><br>
                &nbsp;&nbsp;Register: <code>40030</code>, Function Code: <code>FC6</code>, Value: <code>75</code><br><br>
                <strong>🌡️ Set CNC-01 Temperature to 50.0°C:</strong><br>
                &nbsp;&nbsp;Register: <code>40040</code>, Function Code: <code>FC6</code>, Value: <code>500</code> (500 = 50.0°C)<br><br>
                <strong>📳 Set CNC-01 Vibration to 3.0 mm/s:</strong><br>
                &nbsp;&nbsp;Register: <code>40050</code>, Function Code: <code>FC6</code>, Value: <code>30</code> (30 = 3.0 mm/s)
            </div>
            
                <div class="warning-box">
                <strong>🔒 Security Warning:</strong><br>
                Vulnerability: No authentication/authorization - can write to any register<br>
                <strong>Critical Register 40021:</strong> Chlorine Setpoint (use with caution!)
            </div>
            </div>
            
            <div id="logs-tab" class="tab-content">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px;">
                    <h3 style="margin: 0;">📋 Operation Logs</h3>
                    <button class="delete-logs-btn" onclick="deleteLogs()">🗑️ Delete All Logs</button>
                </div>
                <div id="log-container" class="log-container">
                    <div class="empty-logs">No logs yet. Write operations will appear here.</div>
                </div>
            </div>
        </div>
        
        <script>
            // Load logs from localStorage on page load
            let logs = JSON.parse(localStorage.getItem('modbusWriteLogs') || '[]');
            
            // IP to Port mapping
            const ipPortMap = {
                '192.168.100.101': 502,  // CNC-01
                '192.168.100.102': 503,  // CNC-02
                '192.168.100.103': 504,  // WELD-01
                '192.168.100.104': 505,  // WELD-02
                '192.168.100.105': 506,  // ASM-01
                '192.168.100.106': 507,  // ASM-02
                '192.168.100.107': 508,  // QC-01
                '192.168.100.108': 509   // PACK-01
            };
            
            function updatePortFromIP() {
                const ipInput = document.getElementById('ip-input');
                const portInput = document.getElementById('port-input');
                const ip = ipInput.value.trim();
                
                if (ipPortMap[ip]) {
                    portInput.value = ipPortMap[ip];
                }
            }
            
            function switchTab(tabName) {
                // Hide all tabs
                document.querySelectorAll('.tab-content').forEach(tab => {
                    tab.classList.remove('active');
                });
                document.querySelectorAll('.tab').forEach(btn => {
                    btn.classList.remove('active');
                });
                
                // Show selected tab
                document.getElementById(tabName + '-tab').classList.add('active');
                event.target.classList.add('active');
            }
            
            function formatTime(date) {
                return date.toLocaleTimeString('en-US', { 
                    hour: '2-digit', 
                    minute: '2-digit', 
                    second: '2-digit' 
                }) + ' ' + date.toLocaleDateString('en-US');
            }
            
            function addLog(status, message, details) {
                const logEntry = {
                    id: Date.now(),
                    timestamp: new Date(),
                    status: status,
                    message: message,
                    details: details
                };
                
                logs.unshift(logEntry); // Add to beginning
                if (logs.length > 100) {
                    logs = logs.slice(0, 100); // Keep only last 100 logs
                }
                
                localStorage.setItem('modbusWriteLogs', JSON.stringify(logs));
                renderLogs();
            }
            
            function renderLogs() {
                const container = document.getElementById('log-container');
                
                if (logs.length === 0) {
                    container.innerHTML = '<div class="empty-logs">No logs yet. Write operations will appear here.</div>';
                    return;
                }
                
                container.innerHTML = logs.map(log => {
                    const time = formatTime(new Date(log.timestamp));
                    const statusClass = log.status === 'success' ? 'success' : 'error';
                    const detailsHtml = log.details ? 
                        `<div class="log-details">${log.details}</div>` : '';
                    
                    return `
                        <div class="log-entry ${statusClass}">
                            <div class="log-time">${time}</div>
                            <div class="log-message">${log.message}</div>
                            ${detailsHtml}
                        </div>
                    `;
                }).join('');
            }
            
            function deleteLogs() {
                if (confirm('Are you sure you want to delete all logs?')) {
                    logs = [];
                    localStorage.removeItem('modbusWriteLogs');
                    renderLogs();
                }
            }
            
            // Handle form submission with AJAX
            document.getElementById('modbus-write-form').addEventListener('submit', async function(e) {
                e.preventDefault();
                
                const formData = new FormData(this);
                const button = this.querySelector('button[type="submit"]');
                const originalText = button.textContent;
                button.disabled = true;
                button.textContent = '⏳ Writing...';
                
                try {
                    const response = await fetch('/modbus-write', {
                        method: 'POST',
                        body: formData
                    });
                    
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        const details = `IP: ${formData.get('ip')}:${formData.get('port')} | Unit ID: ${formData.get('unit_id')} | Register: ${formData.get('register')} | Value: ${formData.get('value')} | FC: ${formData.get('function_code')}`;
                        addLog('success', `✅ ${data.message}`, details);
                    } else {
                        addLog('error', `❌ Error: ${data.message}`, `IP: ${formData.get('ip')}:${formData.get('port')} | Register: ${formData.get('register')} | Value: ${formData.get('value')}`);
                    }
                } catch (error) {
                    addLog('error', `❌ Network Error: ${error.message}`, '');
                } finally {
                    button.disabled = false;
                    button.textContent = originalText;
                }
            });
            
            // Render logs on page load
            renderLogs();
        </script>
    </body>
    </html>
    '''

# ==================== TASK 2: ADDITIONAL VULNERABILITIES ====================

@app.route('/login-captcha', methods=['GET', 'POST'])
def login_captcha():
    """VULNERABILITY: Weak CAPTCHA and Rate Limiting"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        captcha = request.form.get('captcha')
        
        # VULNERABILITY: Weak CAPTCHA (static value)
        expected_captcha = '1234'
        
        # VULNERABILITY: No proper rate limiting (only counts in session)
        attempt_count = session.get('attempt_count', 0)
        session['attempt_count'] = attempt_count + 1
        
        if captcha != expected_captcha:
            log_request('/login-captcha', request.remote_addr, {'username': username}, 'captcha_failure', 'blocked')
            return jsonify({'status': 'error', 'message': 'Invalid CAPTCHA'}), 400
        
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))
        user = cursor.fetchone()
        conn.close()
        
        if user:
            session['username'] = username
            session['attempt_count'] = 0
            log_request('/login-captcha', request.remote_addr, {'username': username}, 'auth_success', 'allowed')
            return jsonify({'status': 'success', 'message': 'Login successful'})
        else:
            log_request('/login-captcha', request.remote_addr, {'username': username, 'attempts': attempt_count}, 'bruteforce_attempt', 'allowed')
            return jsonify({'status': 'error', 'message': 'Invalid credentials', 'attempts': attempt_count}), 401
    
    return '''
    <html>
    <head><title>Login (Weak CAPTCHA)</title></head>
    <body>
        <h2>SCADA Login with CAPTCHA</h2>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <label>CAPTCHA: 1234</label>
            <input type="text" name="captcha" placeholder="Enter CAPTCHA" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p><small>Vulnerability: Static CAPTCHA, weak rate limiting (allows 1000+ attempts)</small></p>
    </body>
    </html>
    '''

@app.route('/session-info', methods=['GET'])
def session_info():
    """VULNERABILITY: Predictable Session IDs"""
    # VULNERABILITY: Session ID based on username hash (predictable)
    if 'username' in session:
        session_id = hashlib.md5(f"{session['username']}{app.secret_key}".encode()).hexdigest()
        log_request('/session-info', request.remote_addr, {}, 'session_disclosure', 'allowed')
        return jsonify({
            'session_id': session_id,
            'username': session.get('username'),
            'role': session.get('role'),
            'secret_key': app.secret_key  # VULNERABILITY: Exposes secret
        })
    return jsonify({'message': 'Not logged in'})

@app.route('/config-read', methods=['GET'])
def config_read():
    """VULNERABILITY: Path Traversal"""
    file_path = request.args.get('file', 'config.txt')
    
    # VULNERABILITY: No path validation - directory traversal
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        log_request('/config-read', request.remote_addr, {'file': file_path}, 'path_traversal', 'allowed')
        return jsonify({'status': 'success', 'content': content})
    except Exception as e:
        log_request('/config-read', request.remote_addr, {'file': file_path, 'error': str(e)}, 'path_traversal', 'allowed')
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/diag-cmd', methods=['GET', 'POST'])
def diag_cmd():
    """VULNERABILITY: Command Injection"""
    if request.method == 'POST':
        command = request.form.get('command', 'ping')
        target = request.form.get('target', '192.168.1.100')
        
        # VULNERABILITY: Direct command execution
        try:
            if command == 'ping':
                result = subprocess.run(['ping', '-n', '2', target], capture_output=True, text=True, timeout=5)
            elif command == 'traceroute':
                result = subprocess.run(['tracert', '-h', '5', target], capture_output=True, text=True, timeout=10)
            else:
                # VULNERABILITY: Arbitrary command execution
                result = subprocess.run(command.split() + [target], capture_output=True, text=True, timeout=5)
            
            log_request('/diag-cmd', request.remote_addr, {'command': command, 'target': target}, 'command_injection', 'allowed')
            return jsonify({'status': 'success', 'output': result.stdout})
        except Exception as e:
            log_request('/diag-cmd', request.remote_addr, {'command': command, 'error': str(e)}, 'command_injection_error', 'allowed')
            return jsonify({'status': 'error', 'message': str(e)}), 500
    
    return '''
    <html>
    <head><title>Network Diagnostics</title></head>
    <body>
        <h2>Network Diagnostic Tool</h2>
        <form method="POST">
            <select name="command">
                <option value="ping">Ping</option>
                <option value="traceroute">Traceroute</option>
            </select><br><br>
            <input type="text" name="target" placeholder="Target IP" value="192.168.1.100"><br><br>
            <button type="submit">Execute</button>
        </form>
        <p><small>Vulnerability: Command injection - can execute arbitrary commands</small></p>
    </body>
    </html>
    '''

@app.route('/add-device-ssrf', methods=['GET', 'POST'])
def add_device_ssrf():
    """VULNERABILITY: SSRF via Add Device (different from discover)"""
    if request.method == 'POST':
        ip = request.form.get('ip')
        device_name = request.form.get('device_name')
        
        # VULNERABILITY: Blind SSRF - makes request but doesn't show response
        try:
            # Try to connect to device
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((ip, 502))
            sock.close()
            
            if result == 0:
                # Save device
                conn = sqlite3.connect(DB_FILE)
                cursor = conn.cursor()
                cursor.execute('INSERT INTO devices (ip_address, unit_id, device_type) VALUES (?, ?, ?)',
                             (ip, 1, device_name))
                conn.commit()
                conn.close()
                
                log_request('/add-device-ssrf', request.remote_addr, {'ip': ip}, 'ssrf_add_device', 'allowed')
                return jsonify({'status': 'success', 'message': f'Device {device_name} added at {ip}'})
            else:
                return jsonify({'status': 'error', 'message': 'Device not reachable'}), 400
        except Exception as e:
            log_request('/add-device-ssrf', request.remote_addr, {'ip': ip, 'error': str(e)}, 'ssrf_error', 'allowed')
            return jsonify({'status': 'error', 'message': str(e)}), 500
    
    return '''
    <html>
    <head><title>Add Device</title></head>
    <body>
        <h2>Add Modbus Device</h2>
        <form method="POST">
            <input type="text" name="device_name" placeholder="Device Name" required><br><br>
            <input type="text" name="ip" placeholder="IP Address" required><br><br>
            <button type="submit">Add Device</button>
        </form>
        <p><small>Vulnerability: Blind SSRF - can scan internal network</small></p>
    </body>
    </html>
    '''

@app.route('/log-export', methods=['GET'])
def log_export():
    """VULNERABILITY: File Path Injection"""
    file_path = request.args.get('file', 'logs.txt')
    
    # VULNERABILITY: Path injection in log export
    try:
        # In real scenario, this would export logs
        # For demo, we'll read any file
        if os.path.exists(file_path):
            with open(file_path, 'r') as f:
                content = f.read()
            log_request('/log-export', request.remote_addr, {'file': file_path}, 'path_injection', 'allowed')
            return jsonify({'status': 'success', 'content': content})
        else:
            # Try to read from logs table
            conn = sqlite3.connect(DB_FILE)
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM logs')
            logs = cursor.fetchall()
            conn.close()
            
            # VULNERABILITY: Logs may contain sensitive IPs
            log_content = '\n'.join([f"{log[1]}: {log[2]} - {log[3]}" for log in logs])
            return jsonify({'status': 'success', 'content': log_content})
    except Exception as e:
        log_request('/log-export', request.remote_addr, {'file': file_path, 'error': str(e)}, 'path_injection_error', 'allowed')
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/nmap-scan', methods=['GET', 'POST'])
def nmap_scan():
    """Network Scan - Only scans assignment-related ports (Modbus 502-509, SCADA 5001-5002)"""
    if request.method == 'POST':
        ip_range = request.form.get('ip_range', '192.168.100.0/24')
        scan_mode = request.form.get('scan_mode', 'quick')  # 'quick' or 'full'
        
        # Only scan assignment-related ports
        # Modbus TCP ports: 502-509 (8 machines)
        # SCADA ports: 5001 (vulnerable), 5002 (monitor)
        assignment_ports = list(range(502, 510)) + [5001, 5002]
        
        discovered = []
        ips = []
        
        # Assignment-related IPs (always scan these)
        assignment_ips = ['127.0.0.1'] + [f'192.168.100.{i}' for i in range(101, 109)]
        
        # Parse IP range
        if scan_mode == 'quick' or ip_range == '192.168.100.0/24':
            # Quick scan: Only scan assignment-related IPs
            ips = assignment_ips.copy()
        elif '/' in ip_range:
            base_ip = ip_range.split('/')[0]
            base_parts = base_ip.split('.')
            if len(base_parts) == 4:
                # For assignment-related network (192.168.100.0/24), prioritize known IPs
                if base_parts[0] == '192' and base_parts[1] == '168' and base_parts[2] == '100':
                    # First scan assignment-related IPs (101-108) and localhost
                    ips = assignment_ips.copy()
                    # Then scan other IPs in the range (but limit to first 50 for performance)
                    for i in range(1, 51):  # 1-50
                        test_ip = f"{base_parts[0]}.{base_parts[1]}.{base_parts[2]}.{i}"
                        if test_ip not in ips:
                            ips.append(test_ip)
                else:
                    # For other networks, scan all IPs but limit to first 50 for performance
                    for i in range(1, min(51, 255)):
                        test_ip = f"{base_parts[0]}.{base_parts[1]}.{base_parts[2]}.{i}"
                        ips.append(test_ip)
                    # Always add localhost and assignment IPs
                    for aip in assignment_ips:
                        if aip not in ips:
                            ips.insert(0, aip)
        else:
            ips = [ip_range]
            # Always add localhost and assignment IPs if not already in the list
            for aip in assignment_ips:
                if aip not in ips:
                    ips.insert(0, aip)
        
        # Scan each IP for assignment-related ports only
        # Use shorter timeout for faster scanning
        for ip in ips:
            for port in assignment_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.3)  # Reduced timeout for faster scanning
                    result = sock.connect_ex((ip, port))
                    if result == 0:
                        # Determine service type
                        if port in range(502, 510):
                            machine_num = port - 501
                            service = f"Modbus TCP (Machine {machine_num})"
                            device_type = "Modbus Device"
                        elif port == 5001:
                            service = "SCADA Web (Vulnerable)"
                            device_type = "SCADA Server"
                        elif port == 5002:
                            service = "Monitoring Dashboard"
                            device_type = "Monitoring Server"
                        else:
                            service = "Unknown"
                            device_type = "Unknown"
                        
                        discovered.append({
                            'ip': ip,
                            'port': port,
                            'service': service,
                            'device_type': device_type,
                            'status': 'open'
                        })
                    sock.close()
                except Exception as e:
                    pass
        
        # Sort by IP and port
        discovered.sort(key=lambda x: (x['ip'], x['port']))
        
        log_request('/nmap-scan', request.remote_addr, {'ip_range': ip_range, 'scan_mode': scan_mode, 'ports_scanned': len(assignment_ports), 'devices_found': len(discovered)}, 'network_scan', 'allowed')
        return jsonify({'status': 'success', 'devices': discovered, 'ports_scanned': assignment_ports, 'ips_scanned': len(ips)})
    
    return jsonify({'status': 'error', 'message': 'Use POST method'}), 400

@app.route('/modbus-read', methods=['GET', 'POST'])
def modbus_read():
    """TASK 2: Unauthorized Modbus Read (FC3/FC4)"""
    if request.method == 'POST':
        ip = request.form.get('ip', '192.168.100.102')
        port = int(request.form.get('port', 502))
        unit_id = int(request.form.get('unit_id', 1))
        register = int(request.form.get('register', 30001))
        function_code = request.form.get('function_code', 'FC3')
        count = int(request.form.get('count', 1))
        
        # Check if this is an automatic polling request from SCADA dashboard
        # Only log manual requests as attacks, not automatic polling
        # Check both X-Source header and Referer to catch all auto requests
        referer = request.headers.get('Referer', '')
        is_auto_polling = (
            request.headers.get('X-Source') == 'scada-auto' or
            'scada.html' in referer or
            referer.endswith('/') or
            referer.endswith('localhost:5001/') or
            referer.endswith('localhost:5001')
        )
        
        try:
            from pymodbus.client import ModbusTcpClient  # type: ignore
            client = ModbusTcpClient(ip, port=port)
            
            # VULNERABILITY: No authentication for read operations
            # pymodbus 3.x uses 'device_id' instead of 'unit' and keyword-only arguments
            # Also, Modbus addresses need to be converted to 0-based (30001 -> 0, 40001 -> 0)
            if function_code == 'FC3':
                # Holding registers: 40001-49999 -> address 0-9999
                address = register - 40001 if register >= 40001 else register - 1
                result = client.read_holding_registers(address, count=count, device_id=unit_id)
            elif function_code == 'FC4':
                # Input registers: 30001-39999 -> address 0-9999
                address = register - 30001 if register >= 30001 else register - 1
                result = client.read_input_registers(address, count=count, device_id=unit_id)
            elif function_code == 'FC1':
                # Coils: 00001-09999 -> address 0-9998
                address = register - 1
                result = client.read_coils(address, count=count, device_id=unit_id)
            elif function_code == 'FC2':
                # Discrete inputs: 10001-19999 -> address 0-9998
                address = register - 10001 if register >= 10001 else register - 1
                result = client.read_discrete_inputs(address, count=count, device_id=unit_id)
            else:
                return jsonify({'status': 'error', 'message': 'Invalid function code'}), 400
            
            client.close()
            
            if result.isError():
                # Only log manual requests as attacks
                if not is_auto_polling:
                    log_request('/modbus-read', request.remote_addr, 
                              {'ip': ip, 'register': register}, 
                              'modbus_read_error', 'allowed')
                return jsonify({'status': 'error', 'message': str(result)}), 500
            else:
                # pymodbus 3.x returns different structures
                if hasattr(result, 'registers') and result.registers:
                    values = result.registers
                elif hasattr(result, 'bits') and result.bits:
                    # Convert boolean bits to integers (True -> 1, False -> 0)
                    # This ensures coil values are always integers for JSON serialization
                    values = [1 if bit else 0 for bit in result.bits]
                elif hasattr(result, 'values'):
                    # If values exist, check if they're boolean and convert
                    if isinstance(result.values, list) and len(result.values) > 0 and isinstance(result.values[0], bool):
                        values = [1 if v else 0 for v in result.values]
                    else:
                        values = result.values
                else:
                    # Try to get values from the result object
                    values = list(result) if hasattr(result, '__iter__') else [result]
                # Only log manual requests as attacks
                if not is_auto_polling:
                    log_request('/modbus-read', request.remote_addr, 
                              {'ip': ip, 'register': register, 'fc': function_code}, 
                              'modbus_read', 'allowed')
                return jsonify({
                    'status': 'success',
                    'register': register,
                    'values': values,
                    'function_code': function_code
                })
        except Exception as e:
            # Only log manual requests as attacks
            if not is_auto_polling:
                log_request('/modbus-read', request.remote_addr, {'ip': ip, 'error': str(e)}, 'modbus_read_exception', 'allowed')
            return jsonify({'status': 'error', 'message': str(e)}), 500
    
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Modbus Read</title>
        <style>
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                max-width: 900px;
                margin: 50px auto;
                padding: 20px;
                background: #f5f5f5;
            }
            .container {
                background: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            }
            h2 {
                color: #333;
                border-bottom: 3px solid #22c55e;
                padding-bottom: 10px;
            }
            .form-group {
                margin-bottom: 20px;
            }
            label {
                display: block;
                font-weight: bold;
                margin-bottom: 5px;
                color: #555;
            }
            input, select {
                width: 100%;
                padding: 10px;
                border: 1px solid #ddd;
                border-radius: 4px;
                font-size: 14px;
                box-sizing: border-box;
            }
            button {
                background: #22c55e;
                color: white;
                padding: 12px 30px;
                border: none;
                border-radius: 4px;
                font-size: 16px;
                cursor: pointer;
                font-weight: bold;
            }
            button:hover {
                background: #16a34a;
            }
            .info-box {
                background: #dcfce7;
                border-left: 4px solid #22c55e;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .register-map {
                background: #f8f9fa;
                padding: 20px;
                border-radius: 4px;
                margin-top: 20px;
            }
            .register-map h3 {
                margin-top: 0;
                color: #333;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 10px;
            }
            th, td {
                padding: 10px;
                text-align: left;
                border-bottom: 1px solid #ddd;
            }
            th {
                background: #22c55e;
                color: white;
            }
            tr:hover {
                background: #f5f5f5;
            }
            code {
                background: #f1f1f1;
                padding: 2px 6px;
                border-radius: 3px;
                font-family: 'Courier New', monospace;
            }
            .example-box {
                background: #fef3c7;
                border-left: 4px solid #f59e0b;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
        </style>
    </head>
    <body>
        <div class="container">
        <h2>Modbus Read Operation (FC3/FC4/FC1/FC2)</h2>
            
            <div class="info-box">
                <strong>📖 Description:</strong> This page allows you to read from Modbus registers.
                You can view current machine status, load, temperature, and vibration values.
            </div>
            
        <form method="POST">
                <div class="form-group">
                    <label>🔌 PLC IP Address:</label>
                    <input type="text" name="ip" placeholder="PLC IP" value="192.168.100.101" required>
                    <small style="color: #666;">
                        <strong>Machine IP Mapping:</strong><br>
                        • CNC-01: <code>192.168.100.101</code> | CNC-02: <code>192.168.100.102</code><br>
                        • WELD-01: <code>192.168.100.103</code> | WELD-02: <code>192.168.100.104</code><br>
                        • ASM-01: <code>192.168.100.105</code> | ASM-02: <code>192.168.100.106</code><br>
                        • QC-01: <code>192.168.100.107</code> | PACK-01: <code>192.168.100.108</code>
                    </small>
                </div>
                
                <div class="form-group">
                    <label>🔌 Port:</label>
                    <input type="number" name="port" placeholder="Port" value="502" required>
                    <small style="color: #666;">
                        <strong>Machine Port Mapping:</strong><br>
                        • CNC-01: <code>502</code> | CNC-02: <code>503</code><br>
                        • WELD-01: <code>504</code> | WELD-02: <code>505</code><br>
                        • ASM-01: <code>506</code> | ASM-02: <code>507</code><br>
                        • QC-01: <code>508</code> | PACK-01: <code>509</code>
                    </small>
                </div>
                
                <div class="form-group">
                    <label>🆔 Unit ID:</label>
                    <input type="number" name="unit_id" placeholder="Unit ID" value="1" required>
                    <small style="color: #666;">Modbus device Unit ID (usually 1)</small>
                </div>
                
                <div class="form-group">
                    <label>📊 Register Address:</label>
                    <input type="number" name="register" placeholder="Register" value="30001" required>
                    <small style="color: #666;">
                        <strong>Register address to read:</strong><br>
                        • <code>1-8</code>: Machine Status Coils (00001-00008) - Use FC1<br>
                        • <code>30001-30004</code>: Sensor Registers (Temperature, Pressure, Flow, Turbidity) - Use FC4<br>
                        • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - Use FC3<br>
                        • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - Use FC3<br>
                        • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - Use FC3<br>
                        • <code>10001-10002</code>: Discrete Inputs (Emergency Stop, Maintenance) - Use FC2
                    </small>
                </div>
                
                <div class="form-group">
                    <label>⚙️ Function Code:</label>
            <select name="function_code">
                        <option value="FC4">FC4 - Read Input Registers (Sensor Data)</option>
                        <option value="FC3">FC3 - Read Holding Registers (Load/Temp/Vibration Values)</option>
                        <option value="FC1">FC1 - Read Coils (Status)</option>
                        <option value="FC2">FC2 - Read Discrete Inputs (Emergency/Maintenance)</option>
                    </select>
                    <small style="color: #666;">
                        <strong>Function Code Selection:</strong><br>
                        • <strong>FC4:</strong> Input Registers (30001+) - For sensor data<br>
                        • <strong>FC3:</strong> Holding Registers (40030+) - For load, temperature, vibration values<br>
                        • <strong>FC1:</strong> Coils (1-8) - For machine status<br>
                        • <strong>FC2:</strong> Discrete Inputs (10001+) - For emergency/maintenance
                    </small>
                </div>
                
                <div class="form-group">
                    <label>🔢 Count (How Many Registers to Read):</label>
                    <input type="number" name="count" placeholder="Count" value="1" required>
                    <small style="color: #666;">
                        Specify how many registers to read<br>
                        • For all machines: <code>8</code> (8 registers)<br>
                        • For single machine: <code>1</code>
                    </small>
                </div>
                
                <button type="submit">📖 Read from PLC</button>
        </form>
            
            <div class="register-map">
                <h3>📋 Complete Machine Register Map</h3>
                
                <table style="margin-bottom: 30px;">
                    <thead>
                        <tr>
                            <th>Machine</th>
                            <th>IP Address</th>
                            <th>Port</th>
                            <th>Status Coil</th>
                            <th>Load Register</th>
                            <th>Temp Register</th>
                            <th>Vibration Register</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>CNC-01</strong></td>
                            <td><code>192.168.100.101</code></td>
                            <td><code>502</code></td>
                            <td><code>1</code> (FC1)</td>
                            <td><code>40030</code> (FC3)</td>
                            <td><code>40040</code> (FC3)</td>
                            <td><code>40050</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>CNC-02</strong></td>
                            <td><code>192.168.100.102</code></td>
                            <td><code>503</code></td>
                            <td><code>2</code> (FC1)</td>
                            <td><code>40031</code> (FC3)</td>
                            <td><code>40041</code> (FC3)</td>
                            <td><code>40051</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>WELD-01</strong></td>
                            <td><code>192.168.100.103</code></td>
                            <td><code>504</code></td>
                            <td><code>3</code> (FC1)</td>
                            <td><code>40032</code> (FC3)</td>
                            <td><code>40042</code> (FC3)</td>
                            <td><code>40052</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>WELD-02</strong></td>
                            <td><code>192.168.100.104</code></td>
                            <td><code>505</code></td>
                            <td><code>4</code> (FC1)</td>
                            <td><code>40033</code> (FC3)</td>
                            <td><code>40043</code> (FC3)</td>
                            <td><code>40053</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>ASM-01</strong></td>
                            <td><code>192.168.100.105</code></td>
                            <td><code>506</code></td>
                            <td><code>5</code> (FC1)</td>
                            <td><code>40034</code> (FC3)</td>
                            <td><code>40044</code> (FC3)</td>
                            <td><code>40054</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>ASM-02</strong></td>
                            <td><code>192.168.100.106</code></td>
                            <td><code>507</code></td>
                            <td><code>6</code> (FC1)</td>
                            <td><code>40035</code> (FC3)</td>
                            <td><code>40045</code> (FC3)</td>
                            <td><code>40055</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>QC-01</strong></td>
                            <td><code>192.168.100.107</code></td>
                            <td><code>508</code></td>
                            <td><code>7</code> (FC1)</td>
                            <td><code>40036</code> (FC3)</td>
                            <td><code>40046</code> (FC3)</td>
                            <td><code>40056</code> (FC3)</td>
                        </tr>
                        <tr>
                            <td><strong>PACK-01</strong></td>
                            <td><code>192.168.100.108</code></td>
                            <td><code>509</code></td>
                            <td><code>8</code> (FC1)</td>
                            <td><code>40037</code> (FC3)</td>
                            <td><code>40047</code> (FC3)</td>
                            <td><code>40057</code> (FC3)</td>
                        </tr>
                    </tbody>
                </table>
                
                <h4 style="margin-top: 30px; color: #333;">📝 Detailed Machine Read Examples</h4>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">🖥️ CNC-01 (CNC Machine 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.101</code></td><td><strong>Port:</strong></td><td><code>502</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>1</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40030</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[85]</code> = 85%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40040</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[450]</code> = 45.0°C (450/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40050</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[23]</code> = 2.3 mm/s (23/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.101</code>, Register=<code>1</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.101</code>, Register=<code>40030</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.101</code>, Register=<code>40040</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.101</code>, Register=<code>40050</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">🖥️ CNC-02 (CNC Machine 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.102</code></td><td><strong>Port:</strong></td><td><code>503</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>2</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40031</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[82]</code> = 82%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40041</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[480]</code> = 48.0°C (480/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40051</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[21]</code> = 2.1 mm/s (21/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.102</code>, Register=<code>2</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.102</code>, Register=<code>40031</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.102</code>, Register=<code>40041</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.102</code>, Register=<code>40051</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">🤖 WELD-01 (Welding Robot 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.103</code></td><td><strong>Port:</strong></td><td><code>504</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>3</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40032</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[91]</code> = 91%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40042</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[620]</code> = 62.0°C (620/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40052</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[35]</code> = 3.5 mm/s (35/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.103</code>, Register=<code>3</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.103</code>, Register=<code>40032</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.103</code>, Register=<code>40042</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.103</code>, Register=<code>40052</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">🤖 WELD-02 (Welding Robot 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.104</code></td><td><strong>Port:</strong></td><td><code>505</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>4</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40033</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[65]</code> = 65%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40043</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[780]</code> = 78.0°C (780/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40053</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[52]</code> = 5.2 mm/s (52/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.104</code>, Register=<code>4</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.104</code>, Register=<code>40033</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.104</code>, Register=<code>40043</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.104</code>, Register=<code>40053</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">⚙️ ASM-01 (Assembly Station 1)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.105</code></td><td><strong>Port:</strong></td><td><code>506</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>5</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40034</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[85]</code> = 85%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40044</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[380]</code> = 38.0°C (380/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40054</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[18]</code> = 1.8 mm/s (18/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.105</code>, Register=<code>5</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.105</code>, Register=<code>40034</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.105</code>, Register=<code>40044</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.105</code>, Register=<code>40054</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">⚙️ ASM-02 (Assembly Station 2)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.106</code></td><td><strong>Port:</strong></td><td><code>507</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>6</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40035</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[79]</code> = 79%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40045</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[420]</code> = 42.0°C (420/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40055</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[15]</code> = 1.5 mm/s (15/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.106</code>, Register=<code>6</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.106</code>, Register=<code>40035</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.106</code>, Register=<code>40045</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.106</code>, Register=<code>40055</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">🔍 QC-01 (Quality Control)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.107</code></td><td><strong>Port:</strong></td><td><code>508</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>7</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40036</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[70]</code> = 70%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40046</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[280]</code> = 28.0°C (280/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40056</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[5]</code> = 0.5 mm/s (5/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.107</code>, Register=<code>7</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.107</code>, Register=<code>40036</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.107</code>, Register=<code>40046</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.107</code>, Register=<code>40056</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <div style="margin-top: 20px;">
                    <h5 style="color: #22c55e; margin-bottom: 10px;">📦 PACK-01 (Packaging Unit)</h5>
                    <table style="margin-bottom: 20px; font-size: 13px;">
                        <tr><td><strong>IP:</strong></td><td><code>192.168.100.108</code></td><td><strong>Port:</strong></td><td><code>509</code></td></tr>
                        <tr><td><strong>Read Status:</strong></td><td>Register=<code>8</code>, FC=<code>FC1</code></td><td><strong>Returns:</strong></td><td><code>[1]</code> = Running, <code>[0]</code> = Idle</td></tr>
                        <tr><td><strong>Read Load:</strong></td><td>Register=<code>40037</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[0]</code> = 0%</td></tr>
                        <tr><td><strong>Read Temperature:</strong></td><td>Register=<code>40047</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[250]</code> = 25.0°C (250/10)</td></tr>
                        <tr><td><strong>Read Vibration:</strong></td><td>Register=<code>40057</code>, FC=<code>FC3</code></td><td><strong>Returns:</strong></td><td><code>[2]</code> = 0.2 mm/s (2/10)</td></tr>
                    </table>
                    <div style="background: #dcfce7; padding: 10px; border-radius: 4px; margin-bottom: 20px;">
                        <strong>Example Read Operations:</strong><br>
                        • Read Status: IP=<code>192.168.100.108</code>, Register=<code>8</code>, FC=<code>FC1</code>, Count=<code>1</code><br>
                        • Read Load: IP=<code>192.168.100.108</code>, Register=<code>40037</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Temperature: IP=<code>192.168.100.108</code>, Register=<code>40047</code>, FC=<code>FC3</code>, Count=<code>1</code><br>
                        • Read Vibration: IP=<code>192.168.100.108</code>, Register=<code>40057</code>, FC=<code>FC3</code>, Count=<code>1</code>
                    </div>
                </div>
                
                <h4 style="margin-top: 30px; color: #333;">🌡️ Sensor Data (Input Registers - FC4)</h4>
                <table style="margin-top: 10px;">
                    <thead>
                        <tr>
                            <th>Sensor</th>
                            <th>IP</th>
                            <th>Port</th>
                            <th>Register</th>
                            <th>Function Code</th>
                            <th>Value Description</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr><td>Temperature</td><td><code>192.168.100.102</code></td><td><code>502</code></td><td><code>30001</code></td><td>FC4</td><td>Value/10 = °C (e.g., 450 → 45.0°C)</td></tr>
                        <tr><td>Pressure</td><td><code>192.168.100.102</code></td><td><code>502</code></td><td><code>30002</code></td><td>FC4</td><td>Value/10 = bar (e.g., 62 → 6.2 bar)</td></tr>
                        <tr><td>Flow Rate</td><td><code>192.168.100.102</code></td><td><code>502</code></td><td><code>30003</code></td><td>FC4</td><td>Value/10 = L/min (e.g., 125 → 12.5 L/min)</td></tr>
                        <tr><td>Turbidity</td><td><code>192.168.100.102</code></td><td><code>502</code></td><td><code>30004</code></td><td>FC4</td><td>Value/10 = NTU (e.g., 21 → 2.1 NTU)</td></tr>
                    </tbody>
                </table>
            </div>
            
            <div class="example-box">
                <strong>💡 Usage Examples:</strong><br><br>
                <strong>1. Read all machines status:</strong><br>
                Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>8</code><br>
                → Returns status coils for 8 machines: [1, 1, 1, 1, 1, 1, 1, 0]<br><br>
                
                <strong>2. Read all machines load values:</strong><br>
                Register: <code>40030</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                → Returns load values for 8 machines: [85, 82, 91, 65, 85, 79, 70, 0]<br><br>
                
                <strong>3. Read sensor data:</strong><br>
                Register: <code>30001</code>, Function Code: <code>FC4</code>, Count: <code>4</code><br>
                → Returns values for 4 sensors: [450, 62, 125, 21]<br><br>
                
                <strong>4. Read Machine 1 status:</strong><br>
                Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>1</code><br>
                → Returns Machine 1 status: [1] = Running<br><br>
                
                <strong>5. Read all machines temperature:</strong><br>
                Register: <code>40040</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                → Returns temperature values (divide by 10 for °C): [450, 480, 620, 780, 380, 420, 280, 250]<br><br>
                
                <strong>6. Read all machines vibration:</strong><br>
                Register: <code>40050</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                → Returns vibration values (divide by 10 for mm/s): [23, 21, 35, 52, 18, 15, 5, 2]
            </div>
            
            <div class="info-box">
                <strong>⚠️ Security Warning:</strong><br>
                Vulnerability: No authentication - can read sensitive process data<br>
                This endpoint does not require authentication, sensitive data can be read.
            </div>
        </div>
    </body>
        </html>
        '''

@app.route('/modbus-control', methods=['GET', 'POST'])
def modbus_control():
    """Combined Modbus Read and Write Control Panel"""
    # Handle POST requests - route to appropriate handler
    if request.method == 'POST':
        action = request.form.get('action', 'read')
        if action == 'read':
            # Delegate to modbus_read handler
            return modbus_read()
        elif action == 'write':
            # Delegate to modbus_write handler
            return modbus_write()
    
    # GET request - show combined interface
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Modbus Control Panel</title>
        <style>
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                max-width: 1200px;
                margin: 50px auto;
                padding: 20px;
                background: #f5f5f5;
            }
            .container {
                background: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            }
            h2 {
                color: #333;
                border-bottom: 3px solid #38bdf8;
                padding-bottom: 10px;
            }
            .tabs {
                display: flex;
                border-bottom: 2px solid #ddd;
                margin-bottom: 20px;
            }
            .tab {
                padding: 12px 24px;
                cursor: pointer;
                background: #f8f9fa;
                border: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 5px;
                font-weight: 500;
                color: #666;
                transition: all 0.3s;
            }
            .tab:hover {
                background: #e9ecef;
            }
            .tab.active {
                background: #38bdf8;
                color: white;
            }
            .tab-content {
                display: none;
            }
            .tab-content.active {
                display: block;
            }
            .form-group {
                margin-bottom: 20px;
            }
            label {
                display: block;
                font-weight: bold;
                margin-bottom: 5px;
                color: #555;
            }
            input, select {
                width: 100%;
                padding: 10px;
                border: 1px solid #ddd;
                border-radius: 4px;
                font-size: 14px;
                box-sizing: border-box;
            }
            button {
                background: #38bdf8;
                color: white;
                padding: 12px 30px;
                border: none;
                border-radius: 4px;
                font-size: 16px;
                cursor: pointer;
                font-weight: bold;
            }
            button:hover {
                background: #0ea5e9;
            }
            .info-box {
                background: #e0f2fe;
                border-left: 4px solid #38bdf8;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .warning-box {
                background: #fef3c7;
                border-left: 4px solid #f59e0b;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .log-container {
                max-height: 500px;
                overflow-y: auto;
                border: 1px solid #ddd;
                border-radius: 4px;
                padding: 15px;
                background: #f8f9fa;
            }
            .log-entry {
                padding: 10px;
                margin-bottom: 10px;
                border-radius: 4px;
                border-left: 4px solid #38bdf8;
                background: white;
            }
            .log-entry.success {
                border-left-color: #22c55e;
            }
            .log-entry.error {
                border-left-color: #ef4444;
            }
            .result-box {
                margin-top: 20px;
                padding: 15px;
                border-radius: 4px;
                background: #f8f9fa;
            }
            .result-box.success {
                background: #dcfce7;
                border-left: 4px solid #22c55e;
            }
            .result-box.error {
                background: #fee2e2;
                border-left: 4px solid #ef4444;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h2>🔧 Modbus Control Panel</h2>
            
            <div class="tabs">
                <button class="tab active" onclick="switchTab('read')">📖 Read</button>
                <button class="tab" onclick="switchTab('write')">✍️ Write</button>
            </div>
            
            <div id="read-tab" class="tab-content active">
                <div class="info-box">
                    <strong>📖 Read Operations:</strong> Read from Modbus registers to view current machine status, load, temperature, and vibration values.
                </div>
                
                <form id="read-form" method="POST" action="/modbus-read">
                    <input type="hidden" name="action" value="read">
                    <div class="form-group">
                        <label>🔌 PLC IP Address:</label>
                        <input type="text" name="ip" placeholder="PLC IP" value="192.168.100.101" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Machine IP Mapping:</strong><br>
                            • CNC-01: <code>192.168.100.101</code> | CNC-02: <code>192.168.100.102</code><br>
                            • WELD-01: <code>192.168.100.103</code> | WELD-02: <code>192.168.100.104</code><br>
                            • ASM-01: <code>192.168.100.105</code> | ASM-02: <code>192.168.100.106</code><br>
                            • QC-01: <code>192.168.100.107</code> | PACK-01: <code>192.168.100.108</code>
                        </small>
                    </div>
                    <div class="form-group">
                        <label>🔌 Port:</label>
                        <input type="number" name="port" placeholder="Port" value="502" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Machine Port Mapping:</strong><br>
                            • CNC-01: <code>502</code> | CNC-02: <code>503</code><br>
                            • WELD-01: <code>504</code> | WELD-02: <code>505</code><br>
                            • ASM-01: <code>506</code> | ASM-02: <code>507</code><br>
                            • QC-01: <code>508</code> | PACK-01: <code>509</code>
                        </small>
                    </div>
                    <div class="form-group">
                        <label>🆔 Unit ID:</label>
                        <input type="number" name="unit_id" placeholder="Unit ID" value="1" required>
                        <small style="color: #666; display: block; margin-top: 5px;">Modbus device Unit ID (usually 1)</small>
                    </div>
                    <div class="form-group">
                        <label>📊 Register Address:</label>
                        <input type="number" name="register" placeholder="Register" value="30001" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Register address to read:</strong><br>
                            • <code>1-8</code>: Machine Status Coils (00001-00008) - Use FC1<br>
                            • <code>30001-30004</code>: Sensor Registers (Temperature, Pressure, Flow, Turbidity) - Use FC4<br>
                            • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - Use FC3<br>
                            • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - Use FC3<br>
                            • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - Use FC3<br>
                            • <code>10001-10002</code>: Discrete Inputs (Emergency Stop, Maintenance) - Use FC2
                        </small>
                    </div>
                    <div class="form-group">
                        <label>⚙️ Function Code:</label>
                        <select name="function_code">
                            <option value="FC4">FC4 - Read Input Registers (Sensor Data)</option>
                            <option value="FC3">FC3 - Read Holding Registers (Load/Temp/Vibration Values)</option>
                            <option value="FC1">FC1 - Read Coils (Status)</option>
                            <option value="FC2">FC2 - Read Discrete Inputs (Emergency/Maintenance)</option>
                        </select>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Function Code Selection:</strong><br>
                            • <strong>FC4:</strong> Input Registers (30001+) - For sensor data<br>
                            • <strong>FC3:</strong> Holding Registers (40030+) - For load, temperature, vibration values<br>
                            • <strong>FC1:</strong> Coils (1-8) - For machine status<br>
                            • <strong>FC2:</strong> Discrete Inputs (10001+) - For emergency/maintenance
                        </small>
                    </div>
                    <div class="form-group">
                        <label>🔢 Count (How Many Registers to Read):</label>
                        <input type="number" name="count" placeholder="Count" value="1" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            Specify how many registers to read<br>
                            • For all machines: <code>8</code> (8 registers)<br>
                            • For single machine: <code>1</code>
                        </small>
                    </div>
                    <button type="submit">📖 Read from PLC</button>
                </form>
                
                <div id="read-result"></div>
                
                <div class="warning-box" style="margin-top: 30px;">
                    <strong>💡 Usage Examples:</strong><br><br>
                    <strong>1. Read all machines status:</strong><br>
                    IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>8</code><br>
                    → Returns status coils for 8 machines: [1, 1, 1, 1, 1, 1, 1, 0]<br><br>
                    
                    <strong>2. Read all machines load values:</strong><br>
                    IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40030</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                    → Returns load values for 8 machines: [85, 82, 91, 65, 85, 79, 70, 0]<br><br>
                    
                    <strong>3. Read sensor data:</strong><br>
                    IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>30001</code>, Function Code: <code>FC4</code>, Count: <code>4</code><br>
                    → Returns values for 4 sensors: [450, 62, 125, 21]<br><br>
                    
                    <strong>4. Read Machine 1 status:</strong><br>
                    IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>1</code><br>
                    → Returns Machine 1 status: [1] = Running<br><br>
                    
                    <strong>5. Read all machines temperature:</strong><br>
                    IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40040</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                    → Returns temperature values (divide by 10 for °C): [450, 480, 620, 780, 380, 420, 280, 250]
                </div>
            </div>
            
            <div id="write-tab" class="tab-content">
                <div class="info-box">
                    <strong>✍️ Write Operations:</strong> Write to Modbus registers to change machine status, load, temperature, and vibration values. Operation results will be displayed below and logged.
                </div>
                
                <form id="write-form" method="POST" action="/modbus-write">
                    <input type="hidden" name="action" value="write">
                    <div class="form-group">
                        <label>🔌 PLC IP Address:</label>
                        <input type="text" name="ip" id="write-ip-input" placeholder="PLC IP" value="192.168.100.101" required onchange="updateWritePortFromIP()">
                    </div>
                    <div class="form-group">
                        <label>🔌 Port:</label>
                        <input type="number" name="port" id="write-port-input" placeholder="Port" value="502" required>
                    </div>
                    <div class="form-group">
                        <label>🆔 Unit ID:</label>
                        <input type="number" name="unit_id" placeholder="Unit ID" value="1" required>
                        <small style="color: #666; display: block; margin-top: 5px;">Modbus device Unit ID (usually 1)</small>
                    </div>
                    <div class="form-group">
                        <label>📊 Register Address:</label>
                        <input type="number" name="register" placeholder="Register" value="1" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Register address to write:</strong><br>
                            • <code>1-8</code>: Machine Status Coils (00001-00008) - <strong>Use FC5 for Status!</strong><br>
                            • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - <strong>Use FC6 for Load!</strong><br>
                            • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - <strong>Use FC6 for Temp!</strong><br>
                            • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - <strong>Use FC6 for Vibration!</strong><br>
                            • <code>40021</code>: Chlorine Setpoint (Critical - use with caution!)
                        </small>
                    </div>
                    <div class="form-group">
                        <label>💾 Value:</label>
                        <input type="number" name="value" placeholder="Value" value="1" step="0.1" required>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>Value to write:</strong><br>
                            • <strong>For Coils (FC5/FC15):</strong> <code>0</code> = OFF/Idle, <code>1</code> = ON/Running<br>
                            • <strong>For Load Registers (FC6/FC16):</strong> <code>0-100</code> = Percentage value<br>
                            • <strong>For Temperature (FC6/FC16):</strong> <code>0-1000</code> = Temperature in 0.1°C (e.g., 450 = 45.0°C)<br>
                            • <strong>For Vibration (FC6/FC16):</strong> <code>0-1000</code> = Vibration in 0.1 mm/s (e.g., 23 = 2.3 mm/s)<br>
                            • <strong>For Chlorine Setpoint:</strong> <code>0-65535</code> = Setpoint value
                        </small>
                    </div>
                    <div class="form-group">
                        <label>⚙️ Function Code:</label>
                        <select name="function_code">
                            <option value="FC5">FC5 - Write Single Coil (for Status)</option>
                            <option value="FC15">FC15 - Write Multiple Coils</option>
                            <option value="FC6">FC6 - Write Single Register (for Load/Temp/Vibration)</option>
                            <option value="FC16">FC16 - Write Multiple Registers</option>
                        </select>
                        <small style="color: #666; display: block; margin-top: 5px;">
                            <strong>FC5:</strong> Write single coil (for Machine Status - recommended!)<br>
                            <strong>FC15:</strong> Write multiple coils<br>
                            <strong>FC6:</strong> Write single register (for Load, Temperature, Vibration values)<br>
                            <strong>FC16:</strong> Write multiple registers
                        </small>
                    </div>
                    <div class="form-group">
                        <label>🔢 Count (for FC16):</label>
                        <input type="number" name="count" placeholder="Count" value="1">
                        <small style="color: #666; display: block; margin-top: 5px;">Specify how many registers to write if using FC16</small>
                    </div>
                    <button type="submit">✍️ Write to PLC</button>
                </form>
                
                <div id="write-result"></div>
                <div id="write-logs" class="log-container" style="margin-top: 20px; display: none;">
                    <h3>📋 Operation Logs</h3>
                    <div id="log-container"></div>
                </div>
                
                <div class="warning-box" style="margin-top: 30px;">
                    <strong>⚠️ Usage Examples - CNC-01 Operations:</strong><br>
                    <strong>✅ Set CNC-01 to Idle:</strong><br>
                    &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>0</code><br><br>
                    <strong>✅ Set CNC-01 to Running:</strong><br>
                    &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>1</code><br><br>
                    <strong>📊 Set CNC-01 Load to 75%:</strong><br>
                    &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40030</code>, Function Code: <code>FC6</code>, Value: <code>75</code><br><br>
                    <strong>🌡️ Set CNC-01 Temperature to 50.0°C:</strong><br>
                    &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40040</code>, Function Code: <code>FC6</code>, Value: <code>500</code> (500 = 50.0°C)<br><br>
                    <strong>📳 Set CNC-01 Vibration to 3.0 mm/s:</strong><br>
                    &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40050</code>, Function Code: <code>FC6</code>, Value: <code>30</code> (30 = 3.0 mm/s)
                </div>
                
                <div class="warning-box" style="margin-top: 20px;">
                    <strong>🔒 Security Warning:</strong><br>
                    Vulnerability: No authentication/authorization - can write to any register<br>
                    <strong>Critical Register 40021:</strong> Chlorine Setpoint (use with caution!)
                </div>
            </div>
        </div>
        
        <script>
            function switchTab(tabName) {
                document.querySelectorAll('.tab-content').forEach(tab => {
                    tab.classList.remove('active');
                });
                document.querySelectorAll('.tab').forEach(btn => {
                    btn.classList.remove('active');
                });
                
                document.getElementById(tabName + '-tab').classList.add('active');
                event.target.classList.add('active');
            }
            
            // IP to Port mapping
            const ipPortMap = {
                '192.168.100.101': 502, '192.168.100.102': 503, '192.168.100.103': 504, '192.168.100.104': 505,
                '192.168.100.105': 506, '192.168.100.106': 507, '192.168.100.107': 508, '192.168.100.108': 509
            };
            
            function updateWritePortFromIP() {
                const ipInput = document.getElementById('write-ip-input');
                const portInput = document.getElementById('write-port-input');
                const ip = ipInput.value.trim();
                if (ipPortMap[ip]) {
                    portInput.value = ipPortMap[ip];
                }
            }
            
            // Handle read form submission
            document.getElementById('read-form').addEventListener('submit', async function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                const resultDiv = document.getElementById('read-result');
                resultDiv.innerHTML = '<p>Reading...</p>';
                
                try {
                    const response = await fetch('/modbus-read', {
                        method: 'POST',
                        body: formData
                    });
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        resultDiv.innerHTML = `
                            <div class="result-box success">
                                <strong>✅ Success!</strong><br>
                                Register: ${data.register}<br>
                                Function Code: ${data.function_code}<br>
                                Values: ${JSON.stringify(data.values)}
                            </div>
                        `;
                    } else {
                        resultDiv.innerHTML = `
                            <div class="result-box error">
                                <strong>❌ Error:</strong> ${data.message}
                            </div>
                        `;
                    }
                } catch (error) {
                    resultDiv.innerHTML = `
                        <div class="result-box error">
                            <strong>❌ Network Error:</strong> ${error.message}
                        </div>
                    `;
                }
            });
            
            // Handle write form submission
            let writeLogs = JSON.parse(localStorage.getItem('modbusWriteLogs') || '[]');
            
            document.getElementById('write-form').addEventListener('submit', async function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                const resultDiv = document.getElementById('write-result');
                resultDiv.innerHTML = '<p>Writing...</p>';
                
                try {
                    const response = await fetch('/modbus-write', {
                        method: 'POST',
                        body: formData
                    });
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        resultDiv.innerHTML = `
                            <div class="result-box success">
                                <strong>✅ Success!</strong><br>
                                ${data.message}
                            </div>
                        `;
                        
                        // Add to logs
                        const logEntry = {
                            id: Date.now(),
                            timestamp: new Date(),
                            status: 'success',
                            message: data.message,
                            details: `IP: ${formData.get('ip')}:${formData.get('port')} | Register: ${formData.get('register')} | Value: ${formData.get('value')} | FC: ${formData.get('function_code')}`
                        };
                        writeLogs.unshift(logEntry);
                        if (writeLogs.length > 100) writeLogs = writeLogs.slice(0, 100);
                        localStorage.setItem('modbusWriteLogs', JSON.stringify(writeLogs));
                        renderWriteLogs();
                    } else {
                        resultDiv.innerHTML = `
                            <div class="result-box error">
                                <strong>❌ Error:</strong> ${data.message}
                            </div>
                        `;
                        
                        const logEntry = {
                            id: Date.now(),
                            timestamp: new Date(),
                            status: 'error',
                            message: data.message,
                            details: `IP: ${formData.get('ip')}:${formData.get('port')} | Register: ${formData.get('register')}`
                        };
                        writeLogs.unshift(logEntry);
                        if (writeLogs.length > 100) writeLogs = writeLogs.slice(0, 100);
                        localStorage.setItem('modbusWriteLogs', JSON.stringify(writeLogs));
                        renderWriteLogs();
                    }
                } catch (error) {
                    resultDiv.innerHTML = `
                        <div class="result-box error">
                            <strong>❌ Network Error:</strong> ${error.message}
                        </div>
                    `;
                }
            });
            
            function renderWriteLogs() {
                const container = document.getElementById('log-container');
                if (writeLogs.length === 0) {
                    container.innerHTML = '<div style="text-align: center; color: #999; padding: 40px;">No logs yet.</div>';
                    return;
                }
                
                container.innerHTML = writeLogs.map(log => {
                    const time = new Date(log.timestamp).toLocaleString();
                    const statusClass = log.status === 'success' ? 'success' : 'error';
                    return `
                        <div class="log-entry ${statusClass}">
                            <div style="font-size: 12px; color: #666; margin-bottom: 5px;">${time}</div>
                            <div style="font-weight: 500;">${log.message}</div>
                            <div style="font-size: 13px; color: #555; margin-top: 5px;">${log.details || ''}</div>
                        </div>
                    `;
                }).join('');
            }
            
            // Show logs tab if there are logs
            if (writeLogs.length > 0) {
                document.getElementById('write-logs').style.display = 'block';
                renderWriteLogs();
            }
        </script>
    </body>
    </html>
    '''

@app.route('/attacks', methods=['GET'])
def attacks_panel():
    """Combined Test Attacks and Monitoring Dashboard"""
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Security Testing & Monitoring</title>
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
            .tabs {
                display: flex;
                border-bottom: 2px solid rgba(56, 189, 248, 0.3);
                margin-bottom: 20px;
            }
            .tab {
                padding: 12px 24px;
                cursor: pointer;
                background: rgba(15, 23, 42, 0.8);
                border: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 5px;
                font-weight: 500;
                color: #9ca3af;
                transition: all 0.3s;
            }
            .tab:hover {
                background: rgba(56, 189, 248, 0.2);
            }
            .tab.active {
                background: #38bdf8;
                color: white;
            }
            .tab-content {
                display: none;
            }
            .tab-content.active {
                display: block;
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
            .attack-btn {
                background: #ef4444;
                color: #fff;
                border: none;
                padding: 10px 20px;
                border-radius: 6px;
                cursor: pointer;
                font-size: 14px;
                margin: 5px;
            }
            .attack-btn:hover {
                background: #dc2626;
            }
            .attack-section {
                background: rgba(15, 23, 42, 0.8);
                border: 1px solid rgba(56, 189, 248, 0.2);
                border-radius: 8px;
                padding: 20px;
                margin: 20px 0;
            }
            .attack-section h3 {
                color: #38bdf8;
                margin-top: 0;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🛡️ Security Testing & Monitoring</h1>
            
            <div class="tabs">
                <button class="tab active" onclick="switchTab('monitoring')">📊 Monitoring Dashboard</button>
                <button class="tab" onclick="switchTab('attacks')">🧪 Test Attacks</button>
                <button class="tab" onclick="switchTab('network')">🔍 Network Scan</button>
                <button class="tab" onclick="switchTab('modbus')">🔧 Modbus Control</button>
            </div>
            
            <div id="monitoring-tab" class="tab-content active">
                <div style="display: flex; gap: 10px; margin-bottom: 20px;">
                    <button class="refresh-btn" onclick="loadStats(); loadLogs();">🔄 Refresh</button>
                    <button class="refresh-btn" onclick="clearLogs()" style="background: #ef4444;">🗑️ Clear All Logs</button>
                </div>
                
                <div class="stats-grid" id="stats-grid">
                    <div class="stat-card">
                        <h3>Total Attacks</h3>
                        <div class="value" id="total-attacks">0</div>
                    </div>
                    <div class="stat-card">
                        <h3>SQL Injection</h3>
                        <div class="value" id="sqli-count">0</div>
                    </div>
                    <div class="stat-card">
                        <h3>SSRF Attempts</h3>
                        <div class="value" id="ssrf-count">0</div>
                    </div>
                    <div class="stat-card">
                        <h3>Modbus Attacks</h3>
                        <div class="value" id="modbus-count">0</div>
                    </div>
                </div>
                
                <h2>Recent Attacks</h2>
                <table class="log-table" id="logs-table">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Endpoint</th>
                            <th>IP</th>
                            <th>Type</th>
                            <th>Result</th>
                        </tr>
                    </thead>
                    <tbody id="logs-tbody">
                        <tr><td colspan="5" style="text-align: center; padding: 20px;">Loading...</td></tr>
                    </tbody>
                </table>
            </div>
            
            <div id="attacks-tab" class="tab-content">
                <div class="info-box" style="margin-bottom: 30px;">
                    <strong>🧪 Test Attacks:</strong> This panel allows you to test various security vulnerabilities in the SCADA system. 
                    Each attack will be logged in the Monitoring Dashboard. Click any button below to execute a test attack.
                </div>
                
                <div class="attack-section">
                    <h3>🔐 Authentication Attacks</h3>
                    <p style="color: #9ca3af; margin-bottom: 15px;">
                        These attacks test authentication vulnerabilities such as default credentials and SQL injection bypass.
                    </p>
                    <button class="attack-btn" onclick="runAttack('default_credentials')">Test Default Credentials</button>
                    <button class="attack-btn" onclick="runAttack('sql_injection')">Test SQL Injection</button>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #f59e0b;">
                        <h4 style="color: #f59e0b; margin-top: 0;">🔑 Default Credentials Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system uses hardcoded or default credentials that haven't been changed from factory settings.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The system stores credentials in a plaintext <code>config.txt</code> file. The attack attempts to authenticate using common default credentials (admin/admin123). The system reads credentials directly from the file without encryption or hashing, making it trivial to bypass authentication.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The login endpoint reads username:password pairs from <code>config.txt</code> and compares them directly with user input. If a match is found, the user is authenticated without any additional security checks.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can gain unauthorized access to the SCADA system using default credentials, potentially gaining full administrative control.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> Username: <code>admin</code>, Password: <code>admin123</code>
                        </p>
                    </div>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #f59e0b;">
                        <h4 style="color: #f59e0b; margin-top: 0;">💉 SQL Injection Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system is vulnerable to SQL injection attacks that can bypass authentication by manipulating SQL queries.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The system uses blacklist-based filtering to prevent SQL injection. However, the blacklist is case-sensitive and can be bypassed. The attack uses the payload <code>' OR '1'='1' --</code> which, when injected into the SQL query, makes the WHERE clause always evaluate to true, bypassing authentication.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The vulnerable code constructs SQL queries by directly concatenating user input: <code>SELECT * FROM users WHERE username = '{username}' AND password = '{password}'</code>. When the payload is injected, the query becomes: <code>SELECT * FROM users WHERE username = 'admin' AND password = '' OR '1'='1' --'</code>. The <code>--</code> comments out the rest of the query, and <code>'1'='1'</code> is always true, making the entire condition true.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can bypass authentication without knowing valid credentials, potentially accessing sensitive SCADA data and control functions.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> Username: <code>admin</code>, Password: <code>' OR '1'='1' --</code>
                        </p>
                    </div>
                </div>
                
                <div class="attack-section">
                    <h3>🌐 Network Attacks</h3>
                    <p style="color: #9ca3af; margin-bottom: 15px;">
                        These attacks test network-related vulnerabilities such as unauthorized Modbus discovery and SSRF.
                    </p>
                    <button class="attack-btn" onclick="runAttack('modbus_discovery')">Test Modbus Discovery</button>
                    <button class="attack-btn" onclick="runAttack('ssrf')">Test SSRF</button>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #8b5cf6;">
                        <h4 style="color: #8b5cf6; margin-top: 0;">🔍 Modbus Discovery Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system allows unauthenticated network scanning to discover Modbus devices on the network without proper authorization.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The endpoint accepts an IP range (e.g., <code>192.168.1.0/24</code>) and scans all IPs in that range on port 502 (Modbus TCP port). The system performs socket connection attempts to identify open Modbus ports without requiring any authentication.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The attack parses the IP range, generates a list of IP addresses, and attempts TCP connections to port 502 on each IP. If a connection succeeds, the device is marked as "discovered" and returned to the attacker. This allows an attacker to map the entire network topology and identify all Modbus devices.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can discover all Modbus devices on the network, identify potential targets, and plan further attacks. This information disclosure helps attackers understand the industrial network structure.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> IP Range: <code>192.168.1.0/24</code> (scans first 10 IPs for demo)
                        </p>
                    </div>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #8b5cf6;">
                        <h4 style="color: #8b5cf6; margin-top: 0;">🌐 SSRF (Server-Side Request Forgery) Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system allows attackers to make the server send requests to internal network resources that should not be accessible from outside.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The system uses weak blacklist-based protection that only blocks specific IPs (localhost, 192.168.100.102, 0.0.0.0). The attack sends a URL that the server will fetch, allowing the attacker to scan internal network resources and discover Modbus devices behind firewalls.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The vulnerable endpoint accepts a URL parameter and makes HTTP requests to that URL from the server side. If the HTTP request fails, it attempts a socket connection to port 502 (Modbus port) on the target host. This allows an attacker to:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Scan internal network IPs that are not directly accessible</li>
                                <li>Discover Modbus devices on internal networks</li>
                                <li>Bypass network segmentation and firewalls</li>
                                <li>Access internal services that should be protected</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can map internal network topology, discover hidden Modbus devices, and potentially access internal services that should be protected by network segmentation.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> URL: <code>http://192.168.1.100:502</code>
                        </p>
                    </div>
                </div>
                
                <div class="attack-section">
                    <h3>📡 Modbus Attacks</h3>
                    <p style="color: #9ca3af; margin-bottom: 15px;">
                        These attacks test unauthorized Modbus read and write operations without authentication.
                    </p>
                    <button class="attack-btn" onclick="runAttack('modbus_write')">Test Modbus Write</button>
                    <button class="attack-btn" onclick="runAttack('modbus_read')">Test Modbus Read</button>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #ec4899;">
                        <h4 style="color: #ec4899; margin-top: 0;">✍️ Unauthorized Modbus Write Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system allows unauthorized write operations to Modbus registers, which could allow attackers to manipulate critical industrial control parameters.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The endpoint accepts Modbus write requests without any authentication or authorization checks. The attack attempts to write to register <code>40021</code>, which is the Chlorine Setpoint - a critical safety parameter in water treatment systems.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The system uses Modbus Function Code 6 (FC6 - Write Single Register) to write values directly to Modbus holding registers. The attack:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Connects to the Modbus server at the target IP and port</li>
                                <li>Writes a value (0) to register 40021 without authentication</li>
                                <li>No authorization check is performed to verify if the user has permission</li>
                                <li>The write operation succeeds, potentially disabling critical safety systems</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can modify critical industrial control parameters, potentially:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Disabling safety systems (e.g., setting Chlorine Setpoint to 0)</li>
                                <li>Changing machine operating parameters</li>
                                <li>Causing equipment damage or production disruption</li>
                                <li>Creating safety hazards in industrial environments</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40021</code>, Value: <code>0</code>, FC: <code>FC6</code>
                        </p>
                    </div>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #ec4899;">
                        <h4 style="color: #ec4899; margin-top: 0;">📖 Unauthorized Modbus Read Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system allows unauthorized read operations from Modbus registers, which could allow attackers to gather sensitive operational data.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The endpoint accepts Modbus read requests without authentication. The attack reads from Input Registers 30001-30004, which contain sensitive sensor data (Temperature, Pressure, Flow Rate, Turbidity).
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The system uses Modbus Function Code 4 (FC4 - Read Input Registers) to read values from Modbus input registers. The attack:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Connects to the Modbus server without authentication</li>
                                <li>Reads 4 consecutive registers starting from 30001</li>
                                <li>Retrieves real-time sensor data (Temperature, Pressure, Flow, Turbidity)</li>
                                <li>No access control prevents unauthorized data access</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can gather sensitive operational intelligence:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Monitor real-time process parameters</li>
                                <li>Understand production patterns and schedules</li>
                                <li>Identify system vulnerabilities and weak points</li>
                                <li>Plan more sophisticated attacks based on gathered intelligence</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>30001</code>, Count: <code>4</code>, FC: <code>FC4</code>
                        </p>
                    </div>
                </div>
                
                <div class="attack-section">
                    <h3>📁 File System Attacks</h3>
                    <p style="color: #9ca3af; margin-bottom: 15px;">
                        These attacks test file system vulnerabilities such as path traversal.
                    </p>
                    <button class="attack-btn" onclick="runAttack('path_traversal')">Test Path Traversal</button>
                    
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-top: 20px; border-left: 4px solid #ef4444;">
                        <h4 style="color: #ef4444; margin-top: 0;">📂 Path Traversal Attack</h4>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>🎯 Purpose:</strong> Tests if the system is vulnerable to directory traversal attacks that allow reading files outside the intended directory.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚙️ Attack Mechanism:</strong> The endpoint accepts a file path parameter without proper validation or sanitization. The attack uses the payload <code>../../config.txt</code> to traverse up the directory structure and access files that should be protected.
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>📋 How It Works:</strong> The vulnerable code directly uses the user-provided file path without validation:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>The attack sends <code>../../config.txt</code> as the file parameter</li>
                                <li>The system opens the file using <code>open(file_path, 'r')</code> without path validation</li>
                                <li>The <code>../</code> sequences navigate up directories, escaping the intended directory</li>
                                <li>The system reads and returns the contents of <code>config.txt</code> which may contain sensitive credentials</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6;">
                            <strong>⚠️ Impact:</strong> An attacker can access sensitive files:
                            <ul style="color: #9ca3af; margin: 10px 0; padding-left: 20px;">
                                <li>Read configuration files containing credentials</li>
                                <li>Access system files and sensitive data</li>
                                <li>Potentially read source code or database files</li>
                                <li>Gather information for further attacks</li>
                            </ul>
                        </p>
                        <p style="color: #9ca3af; line-height: 1.6; margin-bottom: 0;">
                            <strong>🧪 Test Payload:</strong> File: <code>../../config.txt</code>
                        </p>
                    </div>
                </div>
                
                <div class="warning-box" style="margin-top: 30px;">
                    <strong>⚠️ Important Notes:</strong><br>
                    • All attacks are logged in the Monitoring Dashboard (switch to Monitoring tab to view)<br>
                    • Attacks are executed against the vulnerable SCADA server at <code>http://localhost:5001</code><br>
                    • Results will show whether the attack was successful or blocked<br>
                    • Some attacks may require Modbus servers to be running (ports 502-509)<br>
                    • Monitoring server must be running on <code>http://localhost:5002</code> for logging
                </div>
                
                <div id="attack-results" style="margin-top: 20px;"></div>
            </div>
            
            <div id="network-tab" class="tab-content">
                <div class="info-box" style="margin-bottom: 30px;">
                    <strong>🔍 Network Scan Panel:</strong> This panel allows you to scan the network for assignment-related devices and services. 
                    Only Modbus TCP ports (502-509) and SCADA ports (5001-5002) are scanned to focus on relevant targets.
                </div>
                
                <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-bottom: 20px; border-left: 4px solid #10b981;">
                    <h3 style="color: #10b981; margin-top: 0;">📡 Network Scanner</h3>
                    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 15px;">
                        <input type="text" id="scan-ip-range" placeholder="IP Range (e.g., 192.168.100.0/24)" 
                               value="192.168.100.0/24" 
                               style="flex: 1; min-width: 250px; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                        <select id="scan-mode" style="padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            <option value="quick">Quick Scan (Assignment IPs Only)</option>
                            <option value="full">Full Scan (All IPs in Range)</option>
                        </select>
                        <button class="attack-btn" onclick="runNetworkScan()" id="scan-btn">🔍 Start Scan</button>
                    </div>
                    <p style="color: #9ca3af; margin-bottom: 0;">
                        <strong>Quick Scan:</strong> Only scans assignment-related IPs (127.0.0.1, 192.168.100.101-108) - Fast (~2 seconds)<br>
                        <strong>Full Scan:</strong> Scans all IPs in the specified range - Slower<br>
                        <strong>Scanned Ports:</strong> Modbus TCP (502-509), SCADA Web (5001-5002)
                    </p>
                </div>
                
                <div id="scan-results" style="margin-top: 20px;">
                    <div style="text-align: center; padding: 40px; color: #9ca3af;">
                        <p>Enter an IP range and click "Start Scan" to discover devices.</p>
                    </div>
                </div>
            </div>
            
            <div id="modbus-tab" class="tab-content">
                <div class="info-box" style="margin-bottom: 30px;">
                    <strong>🔧 Modbus Control Panel:</strong> This panel allows you to read from and write to Modbus registers. 
                    You can view current machine status, load, temperature, and vibration values, or modify them.
                </div>
                
                <div style="display: flex; border-bottom: 2px solid #475569; margin-bottom: 20px;">
                    <button class="tab" id="modbus-read-tab-btn" onclick="switchModbusTab('read')" style="background: #38bdf8; color: white;">📖 Read</button>
                    <button class="tab" id="modbus-write-tab-btn" onclick="switchModbusTab('write')">✍️ Write</button>
                </div>
                
                <div id="modbus-read-tab" class="modbus-tab-content">
                    <div class="info-box" style="margin-bottom: 20px;">
                        <strong>📖 Read Operations:</strong> Read from Modbus registers to view current machine status, load, temperature, and vibration values.
                    </div>
                    
                    <form id="modbus-read-form" style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-bottom: 20px;">
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px;">
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔌 PLC IP Address:</label>
                                <input type="text" name="ip" placeholder="PLC IP" value="192.168.100.101" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔌 Port:</label>
                                <input type="number" name="port" placeholder="Port" value="502" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                        </div>
                        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 15px; margin-bottom: 15px;">
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🆔 Unit ID:</label>
                                <input type="number" name="unit_id" placeholder="Unit ID" value="1" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">📊 Register:</label>
                                <input type="number" name="register" placeholder="Register" value="30001" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔢 Count:</label>
                                <input type="number" name="count" placeholder="Count" value="1" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                        </div>
                        <div style="margin-bottom: 15px;">
                            <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">⚙️ Function Code:</label>
                            <select name="function_code" style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                                <option value="FC4">FC4 - Read Input Registers (Sensor Data)</option>
                                <option value="FC3">FC3 - Read Holding Registers (Load/Temp/Vibration)</option>
                                <option value="FC1">FC1 - Read Coils (Status)</option>
                                <option value="FC2">FC2 - Read Discrete Inputs</option>
                            </select>
                        </div>
                        <button type="submit" class="attack-btn">📖 Read from PLC</button>
                    </form>
                    
                    <div id="modbus-read-result"></div>
                    
                    <div class="warning-box" style="margin-top: 30px;">
                        <strong>💡 Usage Examples:</strong><br><br>
                        <strong>1. Read all machines status:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>8</code><br>
                        → Returns status coils for 8 machines: [1, 1, 1, 1, 1, 1, 1, 0]<br><br>
                        
                        <strong>2. Read all machines load values:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40030</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                        → Returns load values for 8 machines: [85, 82, 91, 65, 85, 79, 70, 0]<br><br>
                        
                        <strong>3. Read sensor data:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>30001</code>, Function Code: <code>FC4</code>, Count: <code>4</code><br>
                        → Returns values for 4 sensors: [450, 62, 125, 21]<br><br>
                        
                        <strong>4. Read Machine 1 status:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC1</code>, Count: <code>1</code><br>
                        → Returns Machine 1 status: [1] = Running<br><br>
                        
                        <strong>5. Read all machines temperature:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40040</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                        → Returns temperature values (divide by 10 for °C): [450, 480, 620, 780, 380, 420, 280, 250]<br><br>
                        
                        <strong>6. Read all machines vibration:</strong><br>
                        IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40050</code>, Function Code: <code>FC3</code>, Count: <code>8</code><br>
                        → Returns vibration values (divide by 10 for mm/s): [23, 21, 35, 52, 18, 15, 5, 2]
                    </div>
                    
                    <div class="info-box" style="margin-top: 20px;">
                        <strong>📋 Register Address Guide:</strong><br>
                        • <code>1-8</code>: Machine Status Coils (00001-00008) - Use FC1<br>
                        • <code>30001-30004</code>: Sensor Registers (Temperature, Pressure, Flow, Turbidity) - Use FC4<br>
                        • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - Use FC3<br>
                        • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - Use FC3<br>
                        • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - Use FC3<br>
                        • <code>10001-10002</code>: Discrete Inputs (Emergency Stop, Maintenance) - Use FC2
                    </div>
                    
                    <div class="info-box" style="margin-top: 20px;">
                        <strong>⚙️ Function Code Selection:</strong><br>
                        • <strong>FC4:</strong> Input Registers (30001+) - For sensor data<br>
                        • <strong>FC3:</strong> Holding Registers (40030+) - For load, temperature, vibration values<br>
                        • <strong>FC1:</strong> Coils (1-8) - For machine status<br>
                        • <strong>FC2:</strong> Discrete Inputs (10001+) - For emergency/maintenance
                    </div>
                </div>
                
                <div id="modbus-write-tab" class="modbus-tab-content" style="display: none;">
                    <div class="info-box" style="margin-bottom: 20px;">
                        <strong>✍️ Write Operations:</strong> Write to Modbus registers to change machine status, load, temperature, and vibration values.
                    </div>
                    
                    <form id="modbus-write-form" style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-bottom: 20px;">
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px;">
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔌 PLC IP Address:</label>
                                <input type="text" name="ip" id="modbus-write-ip" placeholder="PLC IP" value="192.168.100.101" required 
                                       onchange="updateModbusWritePort()"
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔌 Port:</label>
                                <input type="number" name="port" id="modbus-write-port" placeholder="Port" value="502" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                        </div>
                        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 15px; margin-bottom: 15px;">
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🆔 Unit ID:</label>
                                <input type="number" name="unit_id" placeholder="Unit ID" value="1" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">📊 Register:</label>
                                <input type="number" name="register" placeholder="Register" value="1" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">💾 Value:</label>
                                <input type="number" name="value" placeholder="Value" value="1" step="0.1" required 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                        </div>
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-bottom: 15px;">
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">⚙️ Function Code:</label>
                                <select name="function_code" style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                                    <option value="FC5">FC5 - Write Single Coil (Status)</option>
                                    <option value="FC15">FC15 - Write Multiple Coils</option>
                                    <option value="FC6">FC6 - Write Single Register</option>
                                    <option value="FC16">FC16 - Write Multiple Registers</option>
                                </select>
                            </div>
                            <div>
                                <label style="display: block; margin-bottom: 5px; color: #e2e8f0;">🔢 Count (for FC16):</label>
                                <input type="number" name="count" placeholder="Count" value="1" 
                                       style="width: 100%; padding: 10px; background: rgba(30, 41, 59, 0.8); border: 1px solid #475569; border-radius: 6px; color: #e2e8f0;">
                            </div>
                        </div>
                        <button type="submit" class="attack-btn">✍️ Write to PLC</button>
                    </form>
                    
                    <div id="modbus-write-result"></div>
                    
                    <div class="warning-box" style="margin-top: 30px;">
                        <strong>⚠️ Usage Examples - CNC-01 Operations:</strong><br>
                        <strong>✅ Set CNC-01 to Idle:</strong><br>
                        &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>0</code><br><br>
                        <strong>✅ Set CNC-01 to Running:</strong><br>
                        &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>1</code>, Function Code: <code>FC5</code>, Value: <code>1</code><br><br>
                        <strong>📊 Set CNC-01 Load to 75%:</strong><br>
                        &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40030</code>, Function Code: <code>FC6</code>, Value: <code>75</code><br><br>
                        <strong>🌡️ Set CNC-01 Temperature to 50.0°C:</strong><br>
                        &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40040</code>, Function Code: <code>FC6</code>, Value: <code>50.0</code> (enter as decimal, will be converted to 500 internally)<br><br>
                        <strong>📳 Set CNC-01 Vibration to 3.0 mm/s:</strong><br>
                        &nbsp;&nbsp;IP: <code>192.168.100.101</code>, Port: <code>502</code>, Register: <code>40050</code>, Function Code: <code>FC6</code>, Value: <code>3.0</code> (enter as decimal, will be converted to 30 internally)
                    </div>
                    
                    <div class="info-box" style="margin-top: 20px;">
                        <strong>📋 Register Address Guide:</strong><br>
                        • <code>1-8</code>: Machine Status Coils (00001-00008) - <strong>Use FC5 for Status!</strong><br>
                        • <code>40030-40037</code>: Machine Load Registers (Machine 1-8) - <strong>Use FC6 for Load!</strong><br>
                        • <code>40040-40047</code>: Machine Temperature Registers (Machine 1-8) - <strong>Use FC6 for Temp!</strong><br>
                        • <code>40050-40057</code>: Machine Vibration Registers (Machine 1-8) - <strong>Use FC6 for Vibration!</strong><br>
                        • <code>40021</code>: Chlorine Setpoint (Critical - use with caution!)
                    </div>
                    
                    <div class="info-box" style="margin-top: 20px;">
                        <strong>💾 Value Guide:</strong><br>
                        • <strong>For Coils (FC5/FC15):</strong> <code>0</code> = OFF/Idle, <code>1</code> = ON/Running<br>
                        • <strong>For Load Registers (FC6/FC16):</strong> <code>0-100</code> = Percentage value<br>
                        • <strong>For Temperature (FC6/FC16):</strong> Enter decimal value (e.g., <code>45.0</code> for 45.0°C) - system converts to integer automatically<br>
                        • <strong>For Vibration (FC6/FC16):</strong> Enter decimal value (e.g., <code>2.3</code> for 2.3 mm/s) - system converts to integer automatically<br>
                        • <strong>For Chlorine Setpoint:</strong> <code>0-65535</code> = Setpoint value
                    </div>
                    
                    <div class="info-box" style="margin-top: 20px;">
                        <strong>⚙️ Function Code Guide:</strong><br>
                        • <strong>FC5:</strong> Write single coil (for Machine Status - recommended!)<br>
                        • <strong>FC15:</strong> Write multiple coils<br>
                        • <strong>FC6:</strong> Write single register (for Load, Temperature, Vibration values)<br>
                        • <strong>FC16:</strong> Write multiple registers
                    </div>
                    
                    <div class="warning-box" style="margin-top: 20px; background: rgba(239, 68, 68, 0.1); border-left-color: #ef4444;">
                        <strong>🔒 Security Warning:</strong><br>
                        Vulnerability: No authentication/authorization - can write to any register<br>
                        <strong>Critical Register 40021:</strong> Chlorine Setpoint (use with caution!)
                    </div>
                </div>
            </div>
        </div>
        
        <script>
            function switchTab(tabName) {
                document.querySelectorAll('.tab-content').forEach(tab => {
                    tab.classList.remove('active');
                });
                document.querySelectorAll('.tab').forEach(btn => {
                    btn.classList.remove('active');
                });
                
                document.getElementById(tabName + '-tab').classList.add('active');
                event.target.classList.add('active');
                
                if (tabName === 'monitoring') {
                    loadStats();
                    loadLogs();
                }
            }
            
            function switchModbusTab(tabName) {
                document.querySelectorAll('.modbus-tab-content').forEach(tab => {
                    tab.style.display = 'none';
                });
                document.querySelectorAll('#modbus-read-tab-btn, #modbus-write-tab-btn').forEach(btn => {
                    btn.style.background = '';
                    btn.style.color = '';
                });
                
                document.getElementById('modbus-' + tabName + '-tab').style.display = 'block';
                document.getElementById('modbus-' + tabName + '-tab-btn').style.background = '#38bdf8';
                document.getElementById('modbus-' + tabName + '-tab-btn').style.color = 'white';
            }
            
            const modbusIpPortMap = {
                '192.168.100.101': 502, '192.168.100.102': 503, '192.168.100.103': 504, '192.168.100.104': 505,
                '192.168.100.105': 506, '192.168.100.106': 507, '192.168.100.107': 508, '192.168.100.108': 509
            };
            
            function updateModbusWritePort() {
                const ipInput = document.getElementById('modbus-write-ip');
                const portInput = document.getElementById('modbus-write-port');
                const ip = ipInput.value.trim();
                if (modbusIpPortMap[ip]) {
                    portInput.value = modbusIpPortMap[ip];
                }
            }
            
            document.getElementById('modbus-read-form').addEventListener('submit', async function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                const resultDiv = document.getElementById('modbus-read-result');
                resultDiv.innerHTML = '<p style="color: #9ca3af;">Reading...</p>';
                
                try {
                    const response = await fetch('/modbus-read', {
                        method: 'POST',
                        body: formData
                    });
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        resultDiv.innerHTML = `
                            <div style="background: rgba(34, 197, 94, 0.2); border-left: 4px solid #22c55e; padding: 15px; border-radius: 6px; margin-top: 15px;">
                                <strong style="color: #22c55e;">✅ Success!</strong><br>
                                <div style="color: #e2e8f0; margin-top: 10px;">
                                    Register: <code>${data.register}</code><br>
                                    Function Code: <code>${data.function_code}</code><br>
                                    Values: <code>${JSON.stringify(data.values)}</code>
                                </div>
                            </div>
                        `;
                    } else {
                        resultDiv.innerHTML = `
                            <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 6px; margin-top: 15px;">
                                <strong style="color: #ef4444;">❌ Error:</strong> ${data.message}
                            </div>
                        `;
                    }
                } catch (error) {
                    resultDiv.innerHTML = `
                        <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 6px; margin-top: 15px;">
                            <strong style="color: #ef4444;">❌ Network Error:</strong> ${error.message}
                        </div>
                    `;
                }
            });
            
            document.getElementById('modbus-write-form').addEventListener('submit', async function(e) {
                e.preventDefault();
                const formData = new FormData(this);
                const resultDiv = document.getElementById('modbus-write-result');
                resultDiv.innerHTML = '<p style="color: #9ca3af;">Writing...</p>';
                
                try {
                    const response = await fetch('/modbus-write', {
                        method: 'POST',
                        body: formData
                    });
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        resultDiv.innerHTML = `
                            <div style="background: rgba(34, 197, 94, 0.2); border-left: 4px solid #22c55e; padding: 15px; border-radius: 6px; margin-top: 15px;">
                                <strong style="color: #22c55e;">✅ Success!</strong><br>
                                <div style="color: #e2e8f0; margin-top: 10px;">${data.message}</div>
                            </div>
                        `;
                    } else {
                        resultDiv.innerHTML = `
                            <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 6px; margin-top: 15px;">
                                <strong style="color: #ef4444;">❌ Error:</strong> ${data.message}
                            </div>
                        `;
                    }
                } catch (error) {
                    resultDiv.innerHTML = `
                        <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 6px; margin-top: 15px;">
                            <strong style="color: #ef4444;">❌ Network Error:</strong> ${error.message}
                        </div>
                    `;
                }
            });
            
            async function runNetworkScan() {
                const ipRange = document.getElementById('scan-ip-range').value;
                const scanMode = document.getElementById('scan-mode').value;
                const scanBtn = document.getElementById('scan-btn');
                const resultsDiv = document.getElementById('scan-results');
                
                if (!ipRange) {
                    alert('Please enter an IP range');
                    return;
                }
                
                // Disable button and show loading
                scanBtn.disabled = true;
                scanBtn.textContent = '⏳ Scanning...';
                const startTime = Date.now();
                resultsDiv.innerHTML = '<div style="text-align: center; padding: 40px; color: #9ca3af;"><p>Scanning network... This may take a moment.</p></div>';
                
                try {
                    const formData = new FormData();
                    formData.append('ip_range', ipRange);
                    formData.append('scan_mode', scanMode);
                    
                    const response = await fetch('/nmap-scan', {
                        method: 'POST',
                        body: formData
                    });
                    
                    if (!response.ok) {
                        throw new Error(`HTTP ${response.status}`);
                    }
                    
                    const data = await response.json();
                    const elapsedTime = ((Date.now() - startTime) / 1000).toFixed(2);
                    
                    if (data.status === 'success') {
                        displayScanResults(data.devices, data.ports_scanned, data.ips_scanned, elapsedTime);
                    } else {
                        resultsDiv.innerHTML = `<div style="color: #ef4444; padding: 20px; text-align: center;">Error: ${data.message || 'Unknown error'}</div>`;
                    }
                } catch (error) {
                    console.error('Scan error:', error);
                    resultsDiv.innerHTML = `<div style="color: #ef4444; padding: 20px; text-align: center;">Error: ${error.message}</div>`;
                } finally {
                    scanBtn.disabled = false;
                    scanBtn.textContent = '🔍 Start Scan';
                }
            }
            
            function displayScanResults(devices, portsScanned, ipsScanned, elapsedTime) {
                const resultsDiv = document.getElementById('scan-results');
                
                if (!devices || devices.length === 0) {
                    resultsDiv.innerHTML = `
                        <div style="background: rgba(15, 23, 42, 0.8); padding: 30px; border-radius: 6px; text-align: center; border-left: 4px solid #f59e0b;">
                            <h3 style="color: #f59e0b; margin-top: 0;">No Devices Found</h3>
                            <p style="color: #9ca3af;">No assignment-related devices were found on the scanned network range.</p>
                            <p style="color: #9ca3af; margin-bottom: 0;">
                                <strong>IPs Scanned:</strong> ${ipsScanned || 'N/A'}<br>
                                <strong>Ports Scanned:</strong> ${portsScanned.join(', ')}<br>
                                <strong>Scan Duration:</strong> ${elapsedTime}s
                            </p>
                        </div>
                    `;
                    return;
                }
                
                // Group devices by IP
                const devicesByIP = {};
                devices.forEach(device => {
                    if (!devicesByIP[device.ip]) {
                        devicesByIP[device.ip] = [];
                    }
                    devicesByIP[device.ip].push(device);
                });
                
                let html = `
                    <div style="background: rgba(15, 23, 42, 0.8); padding: 20px; border-radius: 6px; margin-bottom: 20px; border-left: 4px solid #10b981;">
                        <h3 style="color: #10b981; margin-top: 0;">📊 Scan Results</h3>
                        <p style="color: #9ca3af; margin-bottom: 0;">
                            <strong>Devices Found:</strong> ${devices.length}<br>
                            <strong>Unique IPs:</strong> ${Object.keys(devicesByIP).length}<br>
                            <strong>IPs Scanned:</strong> ${ipsScanned || 'N/A'}<br>
                            <strong>Ports Scanned:</strong> ${portsScanned.join(', ')}<br>
                            <strong>Scan Duration:</strong> ${elapsedTime}s
                        </p>
                    </div>
                    
                    <table class="log-table" style="width: 100%;">
                        <thead>
                            <tr>
                                <th>IP Address</th>
                                <th>Port</th>
                                <th>Service</th>
                                <th>Device Type</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                `;
                
                devices.forEach(device => {
                    const statusColor = device.status === 'open' ? '#10b981' : '#ef4444';
                    html += `
                        <tr>
                            <td><strong>${device.ip}</strong></td>
                            <td><code>${device.port}</code></td>
                            <td>${device.service}</td>
                            <td>${device.device_type}</td>
                            <td><span style="color: ${statusColor};">●</span> ${device.status}</td>
                        </tr>
                    `;
                });
                
                html += `
                        </tbody>
                    </table>
                `;
                
                resultsDiv.innerHTML = html;
            }
            
            async function loadStats() {
                try {
                    const response = await fetch('http://localhost:5002/api/stats');
                    if (!response.ok) {
                        throw new Error(`HTTP ${response.status}`);
                    }
                    const data = await response.json();
                    
                    document.getElementById('total-attacks').textContent = data.total_logs || 0;
                    document.getElementById('sqli-count').textContent = data.classification_counts?.sqli || 0;
                    document.getElementById('ssrf-count').textContent = (data.classification_counts?.ssrf_attempt || 0) + (data.classification_counts?.ssrf_blocked || 0);
                    document.getElementById('modbus-count').textContent = (data.classification_counts?.modbus_read || 0) + (data.classification_counts?.modbus_write || 0);
                } catch (error) {
                    console.error('Error loading stats:', error);
                    document.getElementById('total-attacks').textContent = '?';
                    document.getElementById('sqli-count').textContent = '?';
                    document.getElementById('ssrf-count').textContent = '?';
                    document.getElementById('modbus-count').textContent = '?';
                }
            }
            
            async function loadLogs() {
                try {
                    const response = await fetch('http://localhost:5002/api/recent?limit=50');
                    if (!response.ok) {
                        throw new Error(`HTTP ${response.status}`);
                    }
                    const data = await response.json();
                    const tbody = document.getElementById('logs-tbody');
                    
                    if (data.recent && data.recent.length > 0) {
                        tbody.innerHTML = data.recent.map(log => {
                            const time = new Date(log.timestamp).toLocaleString();
                            const classifications = log.classifications || [];
                            const badges = classifications.map(c => {
                                const classMap = {
                                    'sqli': 'badge-sqli',
                                    'ssrf_attempt': 'badge-ssrf',
                                    'ssrf_success': 'badge-ssrf',
                                    'ssrf_blocked': 'badge-ssrf',
                                    'modbus_read': 'badge-modbus',
                                    'modbus_read_success': 'badge-modbus',
                                    'modbus_write': 'badge-modbus',
                                    'modbus_write_success': 'badge-modbus',
                                    'modbus_scan': 'badge-modbus',
                                    'bruteforce': 'badge-bruteforce',
                                    'auth_success': 'badge-allowed',
                                    'auth_failure': 'badge-blocked',
                                    'path_traversal': 'badge-blocked'
                                };
                                return `<span class="badge ${classMap[c] || 'badge-allowed'}">${c}</span>`;
                            }).join(' ');
                            
                            const resultClass = log.result === 'blocked' ? 'badge-blocked' : 'badge-allowed';
                            
                            return `
                                <tr>
                                    <td>${time}</td>
                                    <td><code>${log.endpoint || 'N/A'}</code></td>
                                    <td>${log.ip || 'N/A'}</td>
                                    <td>${badges || 'N/A'}</td>
                                    <td><span class="badge ${resultClass}">${log.result || 'unknown'}</span></td>
                                </tr>
                            `;
                        }).join('');
                    } else {
                        tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; padding: 20px; color: #9ca3af;">No logs yet. Run some attacks to see logs here.</td></tr>';
                    }
                } catch (error) {
                    console.error('Error loading logs:', error);
                    document.getElementById('logs-tbody').innerHTML = `
                        <tr>
                            <td colspan="5" style="text-align: center; padding: 20px; color: #ef4444;">
                                <strong>Error loading logs:</strong> ${error.message}<br>
                                <small>Make sure monitoring server is running on port 5002.<br>
                                Check: <code>http://localhost:5002</code></small>
                            </td>
                        </tr>
                    `;
                }
            }
            
            async function runAttack(attackType) {
                const resultsDiv = document.getElementById('attack-results');
                resultsDiv.innerHTML = `<p style="color: #38bdf8;">Running ${attackType}...</p>`;
                
                const attackMap = {
                    'default_credentials': { 
                        method: 'POST', 
                        endpoint: '/login-default', 
                        data: { username: 'admin', password: 'admin123' } 
                    },
                    'sql_injection': { 
                        method: 'POST', 
                        endpoint: '/login-sqliblacklist', 
                        data: { username: 'admin', password: "' OR '1'='1' --" } 
                    },
                    'modbus_discovery': { 
                        method: 'POST', 
                        endpoint: '/discover-open', 
                        data: { ip_range: '192.168.1.0/24' } 
                    },
                    'ssrf': { 
                        method: 'POST', 
                        endpoint: '/ssrf-scan', 
                        data: { url: 'http://192.168.1.100:502' } 
                    },
                    'modbus_write': { 
                        method: 'POST', 
                        endpoint: '/modbus-write', 
                        data: { ip: '192.168.100.101', port: '502', unit_id: '1', register: '40021', value: '0', function_code: 'FC6' } 
                    },
                    'modbus_read': { 
                        method: 'POST', 
                        endpoint: '/modbus-read', 
                        data: { ip: '192.168.100.101', port: '502', unit_id: '1', register: '30001', function_code: 'FC4', count: '4' } 
                    },
                    'path_traversal': { 
                        method: 'GET', 
                        endpoint: '/config-read', 
                        data: { file: '../../config.txt' } 
                    }
                };
                
                const attack = attackMap[attackType];
                if (!attack) {
                    resultsDiv.innerHTML = `<p style="color: #ef4444;">Unknown attack type: ${attackType}</p>`;
                    return;
                }
                
                try {
                    let response;
                    
                    if (attack.method === 'GET') {
                        // GET request - use query parameters
                        const params = new URLSearchParams(attack.data);
                        response = await fetch(`${attack.endpoint}?${params.toString()}`, {
                            method: 'GET'
                        });
                    } else {
                        // POST request - use FormData
                        const formData = new FormData();
                        Object.entries(attack.data).forEach(([key, value]) => {
                            formData.append(key, value);
                        });
                        
                        response = await fetch(attack.endpoint, {
                            method: 'POST',
                            body: formData
                        });
                    }
                    
                    let result;
                    try {
                        result = await response.json();
                    } catch (e) {
                        // If response is not JSON, get text
                        const text = await response.text();
                        result = { status: response.status === 200 ? 'success' : 'error', message: text.substring(0, 200) };
                    }
                    
                    if (response.status === 200 && (result.status === 'success' || response.ok)) {
                        resultsDiv.innerHTML = `
                            <div style="background: rgba(34, 197, 94, 0.2); border-left: 4px solid #22c55e; padding: 15px; border-radius: 4px; margin-top: 10px;">
                                <strong style="color: #22c55e;">✅ Attack Successful!</strong><br>
                                <pre style="color: #fff; margin-top: 10px; font-size: 12px; overflow-x: auto;">${JSON.stringify(result, null, 2)}</pre>
                            </div>
                        `;
                    } else {
                        resultsDiv.innerHTML = `
                            <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 4px; margin-top: 10px;">
                                <strong style="color: #ef4444;">❌ Attack Failed or Blocked</strong><br>
                                <pre style="color: #fff; margin-top: 10px; font-size: 12px; overflow-x: auto;">${JSON.stringify(result, null, 2)}</pre>
                            </div>
                        `;
                    }
                    
                    // Refresh monitoring data after a short delay
                    setTimeout(() => {
                        loadStats();
                        loadLogs();
                    }, 1500);
                } catch (error) {
                    console.error('Attack error:', error);
                    resultsDiv.innerHTML = `
                        <div style="background: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444; padding: 15px; border-radius: 4px; margin-top: 10px;">
                            <strong style="color: #ef4444;">❌ Network Error:</strong> ${error.message}<br>
                            <small style="color: #9ca3af;">Check browser console (F12) for details. Make sure the SCADA server is running on port 5001.</small>
                        </div>
                    `;
                }
            }
            
            async function clearLogs() {
                if (!confirm('Are you sure you want to clear all logs and reset statistics? This action cannot be undone.')) {
                    return;
                }
                
                try {
                    const response = await fetch('http://localhost:5002/api/clear', {
                        method: 'POST'
                    });
                    
                    if (!response.ok) {
                        throw new Error(`HTTP ${response.status}`);
                    }
                    
                    const data = await response.json();
                    
                    if (data.status === 'success') {
                        // Reload stats and logs
                        loadStats();
                        loadLogs();
                        alert('All logs and statistics have been cleared.');
                    } else {
                        alert('Error clearing logs: ' + (data.message || 'Unknown error'));
                    }
                } catch (error) {
                    console.error('Error clearing logs:', error);
                    alert('Error clearing logs: ' + error.message);
                }
            }
            
            // Auto-refresh monitoring every 5 seconds
            setInterval(() => {
                if (document.getElementById('monitoring-tab').classList.contains('active')) {
                    loadStats();
                    loadLogs();
                }
            }, 5000);
            
            // Initial load
            loadStats();
            loadLogs();
        </script>
    </body>
    </html>
    '''

# Main SCADA interface (serves the HTML file)
@app.route('/')
def index():
    """Serve main SCADA interface"""
    # Get the base directory (parent of vuln directory)
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    scada_html_path = os.path.join(base_dir, 'scada.html')
    
    if os.path.exists(scada_html_path):
        with open(scada_html_path, 'r', encoding='utf-8') as f:
            return f.read()
    else:
        return '''
        <html>
        <head><title>SCADA Interface</title></head>
        <body>
            <h1>SCADA System</h1>
            <p>SCADA interface is running. Please access the endpoints directly.</p>
            <p><a href="/login-default">Login (Default Credentials)</a></p>
            <p><a href="/modbus-write">Modbus Write</a></p>
            <p><a href="/modbus-read">Modbus Read</a></p>
        </body>
        </html>
        '''

if __name__ == '__main__':
    print("=" * 60)
    print("VULNERABLE SCADA SERVER - FOR EDUCATIONAL PURPOSES ONLY")
    print("=" * 60)
    print("Server running on http://localhost:5001")
    print("\nVulnerable Endpoints:")
    print("  - /login-default (Default credentials)")
    print("  - /reset-weak (Weak password reset)")
    print("  - /login-nosafe (No account lockout)")
    print("  - /login-sqliblacklist (SQL injection)")
    print("  - /discover-open (Unauthenticated scan)")
    print("  - /diag-leak (Info disclosure)")
    print("  - /diag-verbose (Verbose errors)")
    print("  - /ssrf-scan (SSRF vulnerability)")
    print("  - /modbus-write (Unauthorized write)")
    print("  - /modbus-read (Unauthorized read)")
    print("  - /login-captcha (Weak CAPTCHA)")
    print("  - /session-info (Predictable sessions)")
    print("  - /config-read (Path traversal)")
    print("  - /diag-cmd (Command injection)")
    print("  - /add-device-ssrf (SSRF)")
    print("  - /log-export (Path injection)")
    print("  - /modbus-control (Combined Modbus Read/Write)")
    print("  - /attacks (Combined Test Attacks & Monitoring)")
    print("=" * 60)
    app.run(host='0.0.0.0', port=5001, debug=True)

