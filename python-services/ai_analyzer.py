"""
AI Analyzer Microservice for SecureOps Platform
Enhanced AI analysis service for incident classification and recommendations
"""

from flask import Flask, request, jsonify
import json
from datetime import datetime
import hashlib

app = Flask(__name__)

@app.route('/analyze', methods=['POST'])
def analyze_incident():
    """
    Analyze an incident and return AI-powered insights
    """
    try:
        data = request.json
        incident = data.get('incident', {})
        
        # Generate dynamic analysis based on incident data
        analysis = {
            'incident_id': incident. get('id'),
            'timestamp': datetime.utcnow().isoformat(),
            'summary': generate_summary(incident),
            'severity_assessment': assess_severity(incident),
            'attack_classification': classify_attack(incident),
            'recommended_actions': get_recommendations(incident),
            'mitre_attack':  get_mitre_mapping(incident),
            'confidence':  calculate_confidence(incident),
            'threat_score': calculate_threat_score(incident),
            'affected_systems': identify_affected_systems(incident),
            'indicators': extract_indicators(incident),
            'risk_factors': analyze_risk_factors(incident),
            'timeline_analysis': analyze_timeline(incident)
        }
        
        return jsonify(analysis), 200
        
    except Exception as e:
        return jsonify({'error':  str(e)}), 500


def generate_summary(incident):
    """Generate a dynamic summary based on incident details"""
    detection_type = incident. get('detection_type', 'unknown')
    severity = incident.get('severity', 'medium')
    source_ips = incident.get('source_ips', 'unknown source')
    users = incident.get('users', 'unknown user')
    alert = incident.get('alert', '')
    
    summaries = {
        'brute_force': f"Detected brute force attack from {source_ips} targeting user account(s): {users}.  "
                       f"This {severity} severity incident indicates repeated authentication failures suggesting "
                       f"an automated credential stuffing or password guessing attempt.",
        
        'suspicious_hours': f"Anomalous login activity detected for user {users} from {source_ips} during "
                           f"non-business hours. This {severity} severity event may indicate compromised "
                           f"credentials or unauthorized access attempt.",
        
        'privileged_access': f"Privileged account access attempt detected from {source_ips} for user {users}. "
                            f"This {severity} severity incident requires immediate investigation as it may "
                            f"indicate privilege escalation or lateral movement.",
        
        'user_enumeration': f"User enumeration activity detected from {source_ips}. Multiple username probes "
                           f"suggest reconnaissance activity. {severity. capitalize()} severity - attacker may be "
                           f"building a target list for future attacks.",
        
        'sql_injection': f"SQL injection attempt detected from {source_ips}. This {severity} severity attack "
                        f"targets database integrity and may lead to data exfiltration or manipulation.",
        
        'data_exfiltration': f"Potential data exfiltration detected involving user {users} from {source_ips}. "
                            f"This {severity} severity incident suggests unauthorized data transfer.",
        
        'malware':  f"Malware activity detected on system accessed by {users} from {source_ips}.  "
                   f"This {severity} severity incident requires immediate containment.",
        
        'reconnaissance': f"Network reconnaissance activity detected from {source_ips}. "
                         f"This {severity} severity event indicates potential attack preparation phase."
    }
    
    base_summary = summaries.get(detection_type, 
        f"Security incident detected:  {alert}. Source: {source_ips}, User: {users}. "
        f"Severity: {severity}. Requires investigation and appropriate response.")
    
    return base_summary


def assess_severity(incident):
    """Dynamically assess severity based on multiple factors"""
    base_severity = incident. get('severity', 'medium')
    detection_type = incident. get('detection_type', '')
    users = incident.get('users', '')
    
    # Escalate severity for privileged accounts
    privileged_users = ['root', 'admin', 'administrator', 'system', 'sa']
    if any(priv in users.lower() for priv in privileged_users):
        if base_severity == 'medium':
            return 'high'
        elif base_severity == 'high': 
            return 'critical'
    
    # Escalate for certain attack types
    critical_attacks = ['privileged_access', 'data_exfiltration', 'malware']
    if detection_type in critical_attacks and base_severity in ['low', 'medium']: 
        return 'high'
    
    return base_severity


def classify_attack(incident):
    """Classify the type of attack based on incident data"""
    detection_type = incident.get('detection_type', '')
    alert = incident.get('alert', '').lower()
    
    classifications = {
        'brute_force':  'Brute Force / Credential Stuffing Attack',
        'suspicious_hours': 'Anomalous Access Time - Potential Account Compromise',
        'privileged_access': 'Privileged Account Compromise Attempt',
        'user_enumeration':  'Active Reconnaissance - User Enumeration',
        'sql_injection': 'SQL Injection Attack',
        'data_exfiltration': 'Data Exfiltration / Data Theft',
        'malware': 'Malware Infection / Execution',
        'reconnaissance': 'Network Reconnaissance / Scanning'
    }
    
    # Try to classify from detection_type first
    if detection_type in classifications: 
        return classifications[detection_type]
    
    # Fallback:  analyze alert text
    if 'failed' in alert and 'login' in alert:
        return 'Authentication Attack'
    elif 'privilege' in alert or 'root' in alert or 'admin' in alert:
        return 'Privilege Escalation Attempt'
    elif 'scan' in alert or 'probe' in alert: 
        return 'Network Reconnaissance'
    
    return 'Unclassified Security Incident'


def get_recommendations(incident):
    """Get recommended actions based on incident type and context"""
    detection_type = incident.get('detection_type', '')
    severity = incident.get('severity', 'medium')
    source_ips = incident.get('source_ips', '')
    users = incident.get('users', '')
    
    base_recommendations = {
        'brute_force': [
            f'Immediately block source IP:  {source_ips}',
            f'Force password reset for user: {users}',
            'Implement account lockout policy (5 failed attempts)',
            'Enable multi-factor authentication (MFA)',
            'Review authentication logs for the past 24 hours',
            'Consider implementing CAPTCHA on login forms'
        ],
        'suspicious_hours': [
            f'Verify the legitimacy of login by contacting user: {users}',
            f'Temporarily disable account:  {users} until verified',
            'Review all actions performed during this session',
            'Check for any data access or modifications',
            'Implement time-based access controls',
            'Enable location-based authentication policies'
        ],
        'privileged_access': [
            f'Immediately rotate credentials for:  {users}',
            f'Block source IP: {source_ips} at firewall level',
            'Audit all recent privileged operations',
            'Review PAM (Privileged Access Management) logs',
            'Implement just-in-time privileged access',
            'Enable session recording for privileged accounts',
            'Check for backdoor accounts or persistence mechanisms'
        ],
        'user_enumeration': [
            f'Block source IP: {source_ips}',
            'Implement generic error messages for auth failures',
            'Enable rate limiting on authentication endpoints',
            'Review for follow-up attack attempts',
            'Implement CAPTCHA after multiple failures',
            'Consider using honeypot accounts for detection'
        ],
        'sql_injection': [
            'Immediately patch vulnerable application',
            'Review and sanitize all user inputs',
            'Implement parameterized queries',
            'Deploy Web Application Firewall (WAF)',
            'Audit database for unauthorized changes',
            'Review database access logs'
        ],
        'data_exfiltration': [
            'Immediately isolate affected systems',
            f'Revoke all access for user: {users}',
            'Preserve forensic evidence',
            'Identify scope of data exposure',
            'Initiate incident response procedures',
            'Prepare for breach notification if required',
            'Enable DLP (Data Loss Prevention) controls'
        ],
        'malware':  [
            'Immediately isolate infected system from network',
            'Capture memory dump for forensic analysis',
            'Identify malware family and IOCs',
            'Scan all connected systems',
            'Block identified C2 domains/IPs',
            'Restore from known clean backup',
            'Update antivirus signatures'
        ]
    }
    
    recommendations = base_recommendations. get(detection_type, [
        f'Investigate source IP: {source_ips}',
        f'Review activity for user: {users}',
        'Collect and preserve relevant logs',
        'Determine scope of incident',
        'Escalate to security team if needed'
    ])
    
    # Add severity-based recommendations
    if severity in ['critical', 'high']: 
        recommendations.insert(0, '🚨 URGENT: Escalate to security team immediately')
        recommendations.append('Document all response actions taken')
    
    return recommendations


def get_mitre_mapping(incident):
    """Map incident to MITRE ATT&CK framework with more detail"""
    detection_type = incident.get('detection_type', '')
    
    mitre_mappings = {
        'brute_force': {
            'tactics': ['Credential Access (TA0006)'],
            'techniques': [
                'T1110 - Brute Force',
                'T1110.001 - Password Guessing',
                'T1110.003 - Password Spraying'
            ],
            'mitigations': ['M1032 - Multi-factor Authentication', 'M1036 - Account Use Policies']
        },
        'suspicious_hours': {
            'tactics': ['Initial Access (TA0001)', 'Defense Evasion (TA0005)'],
            'techniques': [
                'T1078 - Valid Accounts',
                'T1078.001 - Default Accounts'
            ],
            'mitigations':  ['M1026 - Privileged Account Management', 'M1017 - User Training']
        },
        'privileged_access': {
            'tactics': ['Privilege Escalation (TA0004)', 'Credential Access (TA0006)'],
            'techniques': [
                'T1078 - Valid Accounts',
                'T1078.003 - Local Accounts',
                'T1548 - Abuse Elevation Control Mechanism'
            ],
            'mitigations': ['M1026 - Privileged Account Management', 'M1028 - Operating System Configuration']
        },
        'user_enumeration': {
            'tactics': ['Reconnaissance (TA0043)', 'Discovery (TA0007)'],
            'techniques': [
                'T1589 - Gather Victim Identity Information',
                'T1087 - Account Discovery'
            ],
            'mitigations':  ['M1056 - Pre-compromise', 'M1030 - Network Segmentation']
        },
        'sql_injection': {
            'tactics': ['Initial Access (TA0001)', 'Collection (TA0009)'],
            'techniques': [
                'T1190 - Exploit Public-Facing Application',
                'T1213 - Data from Information Repositories'
            ],
            'mitigations': ['M1050 - Exploit Protection', 'M1051 - Update Software']
        },
        'data_exfiltration': {
            'tactics':  ['Exfiltration (TA0010)', 'Collection (TA0009)'],
            'techniques': [
                'T1041 - Exfiltration Over C2 Channel',
                'T1567 - Exfiltration Over Web Service',
                'T1048 - Exfiltration Over Alternative Protocol'
            ],
            'mitigations': ['M1057 - Data Loss Prevention', 'M1031 - Network Intrusion Prevention']
        },
        'malware':  {
            'tactics': ['Execution (TA0002)', 'Persistence (TA0003)'],
            'techniques': [
                'T1204 - User Execution',
                'T1053 - Scheduled Task/Job',
                'T1547 - Boot or Logon Autostart Execution'
            ],
            'mitigations': ['M1049 - Antivirus/Antimalware', 'M1038 - Execution Prevention']
        }
    }
    
    return mitre_mappings.get(detection_type, {
        'tactics': ['Unknown Tactic'],
        'techniques': ['Requires manual classification'],
        'mitigations': ['Conduct thorough investigation']
    })


def calculate_confidence(incident):
    """Calculate confidence score based on available data"""
    confidence = 0.5  # Base confidence
    
    # Increase confidence based on available data
    if incident.get('detection_type'):
        confidence += 0.15
    if incident.get('source_ips'):
        confidence += 0.1
    if incident. get('users'):
        confidence += 0.1
    if incident.get('log_snippet'):
        confidence += 0.1
    if incident.get('alert'):
        confidence += 0.05
    
    return min(confidence, 0.95)


def calculate_threat_score(incident):
    """Calculate numerical threat score (0-10) based on multiple factors"""
    severity_scores = {
        'critical': 9,
        'high': 7,
        'medium': 5,
        'low': 3
    }
    
    base_score = severity_scores.get(incident.get('severity', 'medium'), 5)
    
    # Adjust based on detection type
    high_risk_types = ['privileged_access', 'data_exfiltration', 'malware']
    medium_risk_types = ['brute_force', 'sql_injection']
    
    detection_type = incident. get('detection_type', '')
    
    if detection_type in high_risk_types:
        base_score += 1.5
    elif detection_type in medium_risk_types: 
        base_score += 1
    
    # Adjust for privileged users
    users = incident.get('users', '').lower()
    if any(priv in users for priv in ['root', 'admin', 'administrator']):
        base_score += 1
    
    return min(round(base_score, 1), 10)


def analyze_risk_factors(incident):
    """Identify specific risk factors for this incident"""
    risk_factors = []
    
    detection_type = incident. get('detection_type', '')
    severity = incident.get('severity', '')
    users = incident.get('users', '').lower()
    source_ips = incident.get('source_ips', '')
    
    if severity in ['critical', 'high']:
        risk_factors.append({
            'factor': 'High Severity',
            'description': 'Incident classified as high/critical severity',
            'risk_level': 'high'
        })
    
    if any(priv in users for priv in ['root', 'admin', 'administrator', 'system']):
        risk_factors.append({
            'factor': 'Privileged Account',
            'description': f'Involves privileged user account:  {users}',
            'risk_level': 'critical'
        })
    
    if detection_type == 'brute_force': 
        risk_factors. append({
            'factor': 'Credential Attack',
            'description':  'Active attempt to compromise credentials',
            'risk_level': 'high'
        })
    
    if detection_type == 'data_exfiltration':
        risk_factors.append({
            'factor': 'Data Loss Risk',
            'description': 'Potential unauthorized data transfer',
            'risk_level': 'critical'
        })
    
    if source_ips and not source_ips.startswith(('10.', '192.168.', '172.')):
        risk_factors.append({
            'factor': 'External Source',
            'description': f'Attack originates from external IP:  {source_ips}',
            'risk_level': 'medium'
        })
    
    return risk_factors


def analyze_timeline(incident):
    """Provide timeline-based analysis"""
    timestamp = incident.get('timestamp', datetime.utcnow().isoformat())
    
    try:
        incident_time = datetime.fromisoformat(timestamp. replace('Z', '+00:00'))
        hour = incident_time. hour
        
        if 22 <= hour or hour < 6:
            time_risk = 'high'
            time_note = 'Incident occurred during off-hours (10 PM - 6 AM)'
        elif 6 <= hour < 9 or 17 <= hour < 22:
            time_risk = 'medium'
            time_note = 'Incident occurred outside core business hours'
        else:
            time_risk = 'low'
            time_note = 'Incident occurred during normal business hours'
    except:
        time_risk = 'unknown'
        time_note = 'Unable to analyze timestamp'
    
    return {
        'time_risk': time_risk,
        'note': time_note,
        'recommendation': 'Compare with user\'s normal activity patterns' if time_risk != 'low' else 'Verify if activity matches expected behavior'
    }


def identify_affected_systems(incident):
    """Identify systems potentially affected by the incident"""
    systems = []
    
    if incident.get('asset_name'):
        systems.append({'name': incident['asset_name'], 'type': 'primary'})
    
    if incident.get('source_ips'):
        for ip in incident['source_ips']. split(','):
            systems.append({'name': ip.strip(), 'type': 'source_ip'})
    
    if not systems:
        systems.append({'name':  'Unknown - requires investigation', 'type':  'unknown'})
    
    return systems[: 5]


def extract_indicators(incident):
    """Extract indicators of compromise (IOCs)"""
    indicators = {
        'ips': [],
        'users': [],
        'domains': [],
        'hashes': []
    }
    
    if incident.get('source_ips'):
        indicators['ips'] = [ip.strip() for ip in incident['source_ips'].split(',')]
    
    if incident.get('users'):
        indicators['users'] = [user.strip() for user in incident['users'].split(',')]
    
    return indicators


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'AI Analyzer (Enhanced)',
        'version': '2.0',
        'timestamp':  datetime.utcnow().isoformat()
    }), 200


if __name__ == '__main__':
    print("🤖 Starting Enhanced AI Analyzer Microservice...")
    print("📡 Listening on http://localhost:5001")
    print("✨ Version 2.0 - Dynamic Analysis Enabled")
    app.run(host='0.0.0.0', port=5001, debug=True)