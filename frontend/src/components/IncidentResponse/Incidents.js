import React, { useState, useEffect } from 'react';
import { incidentsAPI, assetsAPI, risksAPI } from '../../services/api';

function Incidents() {
    const [incidents, setIncidents] = useState([]);
    const [assets, setAssets] = useState([]);
    const [risks, setRisks] = useState([]);
    const [loading, setLoading] = useState(true);
    const [analyzing, setAnalyzing] = useState(null);
    const [selectedIncident, setSelectedIncident] = useState(null);
    const [analysisResult, setAnalysisResult] = useState(null);
    const [showModal, setShowModal] = useState(false);

    useEffect(() => {
        fetchData();
    }, []);

    const fetchData = async () => {
        try {
            const [incidentsRes, assetsRes, risksRes] = await Promise.all([
                incidentsAPI.getAll(),
                assetsAPI.getAll(),
                risksAPI.getAll()
            ]);
            setIncidents(incidentsRes.data);
            setAssets(assetsRes. data);
            setRisks(risksRes.data);
        } catch (err) {
            console.error('Error fetching data:', err);
        } finally {
            setLoading(false);
        }
    };

    const handleAnalyze = async (incident) => {
        // Clear previous results FIRST
        setAnalysisResult(null);
        setSelectedIncident(null);
        
        try {
            setAnalyzing(incident.id);
            
            // Log what we're sending
            console.log('Analyzing incident:', incident.id, incident.detection_type);
            
            const response = await incidentsAPI.analyze(incident.id);
            
            // Log what we received
            console.log('Analysis response:', response. data);
            
            // Set new results
            setAnalysisResult(response. data);
            setSelectedIncident(incident);
            setShowModal(true);
            
            // Refresh incidents to get updated ai_summary
            fetchData();
        } catch (err) {
            console. error('Error analyzing incident:', err);
            alert('Failed to analyze incident. Make sure the AI service is running on port 5001.');
        } finally {
            setAnalyzing(null);
        }
    };

    const handleLinkAsset = async (incidentId, assetId) => {
        try {
            await incidentsAPI.linkToAsset(incidentId, assetId);
            fetchData();
        } catch (err) {
            console.error('Error linking asset:', err);
            alert('Failed to link asset');
        }
    };

    const handleUpdateStatus = async (incidentId, newStatus) => {
        try {
            await incidentsAPI.update(incidentId, { status: newStatus });
            fetchData();
        } catch (err) {
            console.error('Error updating status:', err);
            alert('Failed to update status');
        }
    };

    const closeModal = () => {
        setShowModal(false);
        // Clear results when closing
        setTimeout(() => {
            setSelectedIncident(null);
            setAnalysisResult(null);
        }, 300);
    };

    const getSeverityColor = (severity) => {
        const colors = {
            critical: '#e53e3e',
            high: '#ed8936',
            medium: '#ecc94b',
            low: '#48bb78'
        };
        return colors[severity] || '#718096';
    };

    if (loading) {
        return <div className="loading"><div className="spinner"></div></div>;
    }

    return (
        <div>
            <div className="page-header">
                <h1 className="page-title">Incidents</h1>
                <p className="page-description">Security incident management with AI-powered analysis</p>
            </div>

            <div className="card">
                <div className="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Alert</th>
                                <th>Severity</th>
                                <th>Status</th>
                                <th>Detection Type</th>
                                <th>Source IPs</th>
                                <th>Linked Asset</th>
                                <th>Timestamp</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {incidents.length > 0 ? (
                                incidents. map((incident) => (
                                    <tr key={incident.id}>
                                        <td>{incident. id}</td>
                                        <td>
                                            <div>
                                                {incident.alert}
                                                {incident.ai_summary && (
                                                    <div style={{ 
                                                        fontSize: '0.8em', 
                                                        color:  '#718096',
                                                        marginTop: '4px',
                                                        fontStyle: 'italic'
                                                    }}>
                                                        🤖 {incident.ai_summary}
                                                    </div>
                                                )}
                                            </div>
                                        </td>
                                        <td>
                                            <span 
                                                style={{ 
                                                    backgroundColor: getSeverityColor(incident.severity), 
                                                    color: 'white',
                                                    padding: '4px 8px',
                                                    borderRadius: '4px',
                                                    fontSize: '0.85em'
                                                }}
                                            >
                                                {incident.severity}
                                            </span>
                                        </td>
                                        <td>
                                            <select
                                                value={incident.status}
                                                onChange={(e) => handleUpdateStatus(incident.id, e. target.value)}
                                                style={{
                                                    padding: '4px 8px',
                                                    borderRadius: '4px',
                                                    border: '1px solid #e2e8f0',
                                                    fontSize: '0.85em'
                                                }}
                                            >
                                                <option value="new">New</option>
                                                <option value="investigating">Investigating</option>
                                                <option value="resolved">Resolved</option>
                                                <option value="false_positive">False Positive</option>
                                            </select>
                                        </td>
                                        <td>{incident.detection_type || 'N/A'}</td>
                                        <td>{incident. source_ips || 'N/A'}</td>
                                        <td>
                                            <select
                                                value={incident.asset_id || ''}
                                                onChange={(e) => e.target.value && handleLinkAsset(incident.id, e.target.value)}
                                                style={{
                                                    padding: '4px 8px',
                                                    borderRadius: '4px',
                                                    border:  '1px solid #e2e8f0',
                                                    fontSize: '0.85em',
                                                    maxWidth: '120px'
                                                }}
                                            >
                                                <option value="">Select Asset</option>
                                                {assets. map(asset => (
                                                    <option key={asset.id} value={asset. id}>
                                                        {asset. name}
                                                    </option>
                                                ))}
                                            </select>
                                        </td>
                                        <td>{new Date(incident.timestamp).toLocaleString()}</td>
                                        <td>
                                            <button
                                                onClick={() => handleAnalyze(incident)}
                                                disabled={analyzing === incident.id}
                                                style={{
                                                    padding: '6px 12px',
                                                    fontSize: '0.85em',
                                                    backgroundColor: '#3182ce',
                                                    color: 'white',
                                                    border:  'none',
                                                    borderRadius: '4px',
                                                    cursor: analyzing === incident.id ? 'wait' : 'pointer',
                                                    opacity: analyzing === incident. id ? 0.7 : 1
                                                }}
                                            >
                                                {analyzing === incident.id ? '⏳ Analyzing.. .' : '🤖 AI Analyze'}
                                            </button>
                                        </td>
                                    </tr>
                                ))
                            ) : (
                                <tr>
                                    <td colSpan="9" style={{ textAlign: 'center' }}>
                                        No incidents found
                                    </td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
            </div>

            {/* AI Analysis Modal - Only render when we have fresh data */}
            {showModal && analysisResult && selectedIncident && (
                <div 
                    style={{
                        position: 'fixed',
                        top:  0,
                        left: 0,
                        right: 0,
                        bottom: 0,
                        backgroundColor: 'rgba(0, 0, 0, 0.5)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent:  'center',
                        zIndex:  1000
                    }}
                    onClick={closeModal}
                >
                    <div 
                        style={{
                            backgroundColor: 'white',
                            borderRadius: '8px',
                            padding: '24px',
                            maxWidth: '700px',
                            width: '90%',
                            maxHeight: '80vh',
                            overflow: 'auto',
                            boxShadow: '0 4px 20px rgba(0,0,0,0.2)'
                        }}
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                            <h2 style={{ margin: 0, color: '#2d3748' }}>
                                🤖 AI Analysis - Incident #{selectedIncident.id}
                            </h2>
                            <button 
                                onClick={closeModal}
                                style={{
                                    background: 'none',
                                    border: 'none',
                                    fontSize: '24px',
                                    cursor: 'pointer',
                                    color: '#718096'
                                }}
                            >
                                ×
                            </button>
                        </div>

                        {/* Incident Info Box */}
                        <div style={{ 
                            backgroundColor: '#f7fafc', 
                            padding: '12px', 
                            borderRadius: '6px',
                            marginBottom: '20px',
                            borderLeft: `4px solid ${getSeverityColor(selectedIncident.severity)}`
                        }}>
                            <div><strong>Alert:</strong> {selectedIncident.alert}</div>
                            <div><strong>Detection Type:</strong> {selectedIncident.detection_type || 'N/A'}</div>
                            <div><strong>Source IPs:</strong> {selectedIncident. source_ips || 'N/A'}</div>
                            <div><strong>Users:</strong> {selectedIncident.users || 'N/A'}</div>
                        </div>

                        {/* Summary Section */}
                        <div style={{ marginBottom: '20px' }}>
                            <h3 style={{ color: '#4a5568', marginBottom: '8px' }}>📋 Analysis Summary</h3>
                            <p style={{ color: '#4a5568', lineHeight: '1.6', backgroundColor: '#f0fff4', padding: '12px', borderRadius:  '6px' }}>
                                {analysisResult.summary}
                            </p>
                        </div>

                        {/* Attack Classification */}
                        <div style={{ marginBottom: '20px' }}>
                            <h3 style={{ color: '#4a5568', marginBottom: '8px' }}>🎯 Attack Classification</h3>
                            <span style={{
                                backgroundColor: '#e53e3e',
                                color: 'white',
                                padding: '6px 14px',
                                borderRadius: '4px',
                                fontWeight: 'bold',
                                fontSize:  '1. 1em'
                            }}>
                                {analysisResult.attack_classification}
                            </span>
                        </div>

                        {/* Threat Score & Confidence */}
                        <div style={{ display: 'flex', gap: '20px', marginBottom:  '20px' }}>
                            <div style={{ flex:  1, backgroundColor: '#fff5f5', padding:  '16px', borderRadius:  '8px', textAlign: 'center' }}>
                                <h3 style={{ color:  '#4a5568', marginBottom: '8px', marginTop: 0 }}>⚠️ Threat Score</h3>
                                <div style={{
                                    fontSize: '2. 5em',
                                    fontWeight: 'bold',
                                    color: analysisResult.threat_score >= 7 ? '#e53e3e' : 
                                           analysisResult.threat_score >= 5 ? '#ed8936' : '#48bb78'
                                }}>
                                    {analysisResult.threat_score}/10
                                </div>
                            </div>
                            <div style={{ flex: 1, backgroundColor: '#ebf8ff', padding: '16px', borderRadius: '8px', textAlign:  'center' }}>
                                <h3 style={{ color: '#4a5568', marginBottom: '8px', marginTop: 0 }}>📊 Confidence</h3>
                                <div style={{ fontSize: '2.5em', fontWeight: 'bold', color: '#3182ce' }}>
                                    {((analysisResult.confidence || 0) * 100).toFixed(0)}%
                                </div>
                            </div>
                        </div>

                        {/* Severity Assessment */}
                        {analysisResult.severity_assessment && (
                            <div style={{ marginBottom: '20px' }}>
                                <h3 style={{ color:  '#4a5568', marginBottom: '8px' }}>🔴 Severity Assessment</h3>
                                <span style={{
                                    backgroundColor: getSeverityColor(analysisResult.severity_assessment),
                                    color: 'white',
                                    padding: '4px 12px',
                                    borderRadius: '4px',
                                    textTransform: 'uppercase',
                                    fontWeight: 'bold'
                                }}>
                                    {analysisResult. severity_assessment}
                                </span>
                            </div>
                        )}

                        {/* MITRE ATT&CK Mapping */}
                        {analysisResult.mitre_attack && (
                            <div style={{ marginBottom: '20px' }}>
                                <h3 style={{ color: '#4a5568', marginBottom: '8px' }}>🛡️ MITRE ATT&CK Mapping</h3>
                                <div style={{ backgroundColor: '#edf2f7', padding: '12px', borderRadius:  '6px' }}>
                                    <div style={{ marginBottom:  '10px' }}>
                                        <strong>Tactics:</strong>
                                        <div style={{ marginTop: '6px' }}>
                                            {analysisResult.mitre_attack.tactics?. map((tactic, i) => (
                                                <span key={i} style={{
                                                    backgroundColor: '#805ad5',
                                                    color:  'white',
                                                    padding: '4px 10px',
                                                    borderRadius:  '4px',
                                                    marginRight: '6px',
                                                    marginBottom: '6px',
                                                    display: 'inline-block',
                                                    fontSize: '0.9em'
                                                }}>
                                                    {tactic}
                                                </span>
                                            ))}
                                        </div>
                                    </div>
                                    <div style={{ marginBottom: '10px' }}>
                                        <strong>Techniques:</strong>
                                        <div style={{ marginTop: '6px' }}>
                                            {analysisResult.mitre_attack.techniques?.map((technique, i) => (
                                                <span key={i} style={{
                                                    backgroundColor: '#2b6cb0',
                                                    color: 'white',
                                                    padding: '4px 10px',
                                                    borderRadius: '4px',
                                                    marginRight: '6px',
                                                    marginBottom: '6px',
                                                    display: 'inline-block',
                                                    fontSize:  '0.9em'
                                                }}>
                                                    {technique}
                                                </span>
                                            ))}
                                        </div>
                                    </div>
                                    {analysisResult.mitre_attack.mitigations && (
                                        <div>
                                            <strong>Mitigations:</strong>
                                            <div style={{ marginTop:  '6px' }}>
                                                {analysisResult. mitre_attack. mitigations?.map((mitigation, i) => (
                                                    <span key={i} style={{
                                                        backgroundColor: '#38a169',
                                                        color:  'white',
                                                        padding: '4px 10px',
                                                        borderRadius: '4px',
                                                        marginRight: '6px',
                                                        marginBottom:  '6px',
                                                        display: 'inline-block',
                                                        fontSize: '0.9em'
                                                    }}>
                                                        {mitigation}
                                                    </span>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            </div>
                        )}

                        {/* Risk Factors (New in enhanced version) */}
                        {analysisResult.risk_factors && analysisResult.risk_factors.length > 0 && (
                            <div style={{ marginBottom: '20px' }}>
                                <h3 style={{ color: '#4a5568', marginBottom:  '8px' }}>⚡ Risk Factors</h3>
                                <div style={{ backgroundColor: '#fffaf0', padding: '12px', borderRadius: '6px' }}>
                                    {analysisResult.risk_factors.map((factor, index) => (
                                        <div key={index} style={{ 
                                            marginBottom: '10px', 
                                            paddingBottom: '10px',
                                            borderBottom: index < analysisResult.risk_factors.length - 1 ? '1px solid #fbd38d' : 'none'
                                        }}>
                                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                                <span style={{
                                                    backgroundColor: factor.risk_level === 'critical' ? '#e53e3e' :  
                                                                   factor.risk_level === 'high' ? '#ed8936' : '#ecc94b',
                                                    color: 'white',
                                                    padding: '2px 8px',
                                                    borderRadius:  '4px',
                                                    fontSize: '0.8em',
                                                    textTransform: 'uppercase'
                                                }}>
                                                    {factor.risk_level}
                                                </span>
                                                <strong>{factor.factor}</strong>
                                            </div>
                                            <p style={{ margin: '4px 0 0 0', color: '#718096', fontSize: '0.9em' }}>
                                                {factor.description}
                                            </p>
                                        </div>
                                    ))}
                                </div>
                            </div>
                        )}

                        {/* Timeline Analysis (New in enhanced version) */}
                        {analysisResult. timeline_analysis && (
                            <div style={{ marginBottom:  '20px' }}>
                                <h3 style={{ color: '#4a5568', marginBottom: '8px' }}>🕐 Timeline Analysis</h3>
                                <div style={{ 
                                    backgroundColor: analysisResult.timeline_analysis.time_risk === 'high' ?  '#fff5f5' : 
                                                    analysisResult.timeline_analysis.time_risk === 'medium' ? '#fffaf0' : '#f0fff4',
                                    padding: '12px', 
                                    borderRadius: '6px' 
                                }}>
                                    <p style={{ margin: '0 0 8px 0' }}><strong>{analysisResult.timeline_analysis.note}</strong></p>
                                    <p style={{ margin:  0, color: '#718096', fontSize: '0.9em' }}>
                                        💡 {analysisResult.timeline_analysis.recommendation}
                                    </p>
                                </div>
                            </div>
                        )}

                        {/* Recommended Actions */}
                        {analysisResult.recommended_actions && (
                            <div style={{ marginBottom: '20px' }}>
                                <h3 style={{ color: '#4a5568', marginBottom:  '8px' }}>✅ Recommended Actions</h3>
                                <ol style={{ margin: 0, paddingLeft: '20px', color: '#4a5568' }}>
                                    {analysisResult. recommended_actions.map((action, index) => (
                                        <li key={index} style={{ 
                                            marginBottom: '8px',
                                            padding: '8px',
                                            backgroundColor: index === 0 ? '#fed7d7' :  '#f7fafc',
                                            borderRadius: '4px'
                                        }}>
                                            {action}
                                        </li>
                                    ))}
                                </ol>
                            </div>
                        )}

                        {/* Indicators of Compromise */}
                        {analysisResult.indicators && (
                            <div style={{ marginBottom:  '20px' }}>
                                <h3 style={{ color: '#4a5568', marginBottom: '8px' }}>🔍 Indicators of Compromise (IOCs)</h3>
                                <div style={{ backgroundColor:  '#fff5f5', padding: '12px', borderRadius:  '6px' }}>
                                    {analysisResult.indicators. ips?. length > 0 && (
                                        <div style={{ marginBottom: '8px' }}>
                                            <strong>IP Addresses:</strong>
                                            <div style={{ marginTop: '4px' }}>
                                                {analysisResult.indicators.ips.map((ip, i) => (
                                                    <code key={i} style={{
                                                        backgroundColor: '#fc8181',
                                                        color: 'white',
                                                        padding: '2px 8px',
                                                        borderRadius:  '4px',
                                                        marginRight: '6px',
                                                        fontSize: '0.9em'
                                                    }}>
                                                        {ip}
                                                    </code>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                    {analysisResult.indicators.users?.length > 0 && (
                                        <div>
                                            <strong>Users:</strong>
                                            <div style={{ marginTop: '4px' }}>
                                                {analysisResult.indicators.users.map((user, i) => (
                                                    <code key={i} style={{
                                                        backgroundColor: '#f6ad55',
                                                        color: 'white',
                                                        padding:  '2px 8px',
                                                        borderRadius:  '4px',
                                                        marginRight: '6px',
                                                        fontSize: '0.9em'
                                                    }}>
                                                        {user}
                                                    </code>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            </div>
                        )}

                        {/* Close Button */}
                        <div style={{ textAlign: 'right', marginTop: '24px', borderTop: '1px solid #e2e8f0', paddingTop:  '16px' }}>
                            <button 
                                onClick={closeModal}
                                style={{
                                    padding: '10px 24px',
                                    backgroundColor: '#3182ce',
                                    color: 'white',
                                    border: 'none',
                                    borderRadius:  '6px',
                                    cursor: 'pointer',
                                    fontSize: '1em'
                                }}
                            >
                                Close Analysis
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}

export default Incidents;