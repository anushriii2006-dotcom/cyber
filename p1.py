import re
import math
import socket
import ssl
import urllib.parse
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # Enable Cross-Origin Resource Sharing for the frontend

# --- 1. URL & Security Header Scanner ---
@app.route('/api/scan-url', methods=['POST'])
def scan_url():
    data = request.json
    target_url = data.get('url', '').strip()

    if not target_url:
        return jsonify({'error': 'URL is required'}), 400

    if not target_url.startswith(('http://', 'https://')):
        target_url = 'https://' + target_url

    parsed_url = urllib.parse.urlparse(target_url)
    hostname = parsed_url.hostname

    report = {
        'url': target_url,
        'ssl_valid': False,
        'phishing_indicators': [],
        'security_headers': {},
        'risk_score': 0  # 0 (Safe) to 100 (Critical)
    }

    # Phishing Heuristic Checks
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname or ''):
        report['phishing_indicators'].append("Uses raw IP address instead of domain name")
        report['risk_score'] += 30
    if '@' in target_url:
        report['phishing_indicators'].append("Contains '@' symbol (URL obfuscation technique)")
        report['risk_score'] += 25
    if len(target_url) > 75:
        report['phishing_indicators'].append("Abnormally long URL (>75 characters)")
        report['risk_score'] += 10
    if target_url.startswith('http://'):
        report['phishing_indicators'].append("Unencrypted HTTP protocol used")
        report['risk_score'] += 25

    # SSL Certificate Check
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                report['ssl_valid'] = True
    except Exception:
        report['ssl_valid'] = False
        report['phishing_indicators'].append("Invalid or missing SSL/TLS certificate")
        report['risk_score'] += 20

    # HTTP Security Headers Check
    expected_headers = [
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'X-Frame-Options',
        'X-Content-Type-Options',
        'Referrer-Policy'
    ]
    try:
        resp = requests.get(target_url, timeout=4, allow_redirects=True)
        for header in expected_headers:
            if header in resp.headers:
                report['security_headers'][header] = "Present"
            else:
                report['security_headers'][header] = "Missing"
                report['risk_score'] += 5
    except requests.exceptions.RequestException as e:
        return jsonify({'error': f'Could not reach target: {str(e)}'}), 502

    report['risk_score'] = min(report['risk_score'], 100)
    return jsonify(report)


# --- 2. Password Entropy & Strength Analyzer ---
@app.route('/api/check-password', methods=['POST'])
def check_password():
    data = request.json
    password = data.get('password', '')

    if not password:
        return jsonify({'error': 'Password is required'}), 400

    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'[0-9]', password): charset += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset += 32

    entropy = round(len(password) * math.log2(charset), 2) if charset > 0 else 0

    feedback = []
    if len(password) < 12:
        feedback.append("Increase length to at least 12 characters.")
    if not re.search(r'[A-Z]', password):
        feedback.append("Add uppercase letters.")
    if not re.search(r'[0-9]', password):
        feedback.append("Add numbers.")
    if not re.search(r'[^a-zA-Z0-9]', password):
        feedback.append("Add special characters (!@#$%).")

    if entropy < 40:
        strength = "Weak"
    elif entropy < 60:
        strength = "Moderate"
    elif entropy < 80:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return jsonify({
        'length': len(password),
        'entropy_bits': entropy,
        'strength': strength,
        'feedback': feedback
    })


# --- 3. Simulated Threat Intelligence / Hash Lookup ---
@app.route('/api/check-hash', methods=['POST'])
def check_hash():
    data = request.json
    file_hash = data.get('hash', '').strip().lower()

    # Sample database of known malicious SHA-256 / MD5 hashes (e.g., EICAR test string)
    known_malware = {
        "44d88612fea8a8f36de82e1278abb02f": "EICAR-Test-File (MD5)",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File (SHA-256)",
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "Compromised Credential Hash"
    }

    if file_hash in known_malware:
        return jsonify({
            'malicious': True,
            'threat_name': known_malware[file_hash],
            'action': 'Quarantine Immediately'
        })
    return jsonify({
        'malicious': False,
        'threat_name': 'Clean / Unknown Hash',
        'action': 'No Threat Detected'
    })


if __name__ == '__main__':
    print("Starting CyberSec Backend on http://127.0.0.1:5000")
    app.run(debug=True, port=5000)