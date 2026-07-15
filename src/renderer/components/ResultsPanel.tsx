import React from 'react';
import './ResultsPanel.css';

interface ResultsPanelProps {
  result: any;
}

export const ResultsPanel: React.FC<ResultsPanelProps> = ({ result }) => {
  if (!result) {
    return (
      <div className="results-panel glass-panel">
        <h2 className="panel-title">Scan Results</h2>
        <div className="empty-state">
          <div className="empty-icon">🛡️</div>
          <h3>No Results Yet</h3>
          <p>Start a Snyk scan to discover dependency vulnerabilities.</p>
        </div>
      </div>
    );
  }

  const vulnsBySeverity = result.vulnerabilities?.reduce((acc: any, v: any) => {
    acc[v.severity] = (acc[v.severity] || 0) + 1;
    return acc;
  }, {}) || {};

  return (
    <div className="results-panel glass-panel">
      <h2 className="panel-title">Scan Results</h2>
      <div className="results-summary">
        <div className="summary-item">
          <strong>Status:</strong> <span className={`status-${result.status}`}>{result.status}</span>
        </div>
        {result.duration && (
          <div className="summary-item">
            <strong>Duration:</strong> {result.duration} seconds
          </div>
        )}
        {result.dependencies && (
          <div className="summary-item">
            <strong>Dependencies Scanned:</strong> {result.dependencies.length}
          </div>
        )}
        {result.vulnerabilities && (
          <div className="summary-item">
            <strong>Vulnerabilities Found:</strong> {result.vulnerabilities.length}
          </div>
        )}
        {Object.keys(vulnsBySeverity).length > 0 && (
          <div className="summary-item">
            <strong>By Severity:</strong>
            {Object.entries(vulnsBySeverity).map(([sev, count]: [string, any]) => (
              <span key={sev} className={`severity-badge ${sev}`} style={{ marginLeft: '10px' }}>
                {sev}: {count}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="results-content">
        {result.vulnerabilities && result.vulnerabilities.length > 0 ? (
          <div className="vulnerabilities-section">
            <h3 style={{ color: '#00ffff', marginBottom: '15px' }}>Vulnerabilities</h3>
            <div className="vulnerabilities-list" style={{ maxHeight: '400px', overflowY: 'auto' }}>
              {result.vulnerabilities.map((vuln: any, index: number) => (
                <div key={index} className={`vuln-card glass-card severity-${vuln.severity}`}>
                  <div className="vuln-header">
                    <div className="vuln-title">{vuln.title}</div>
                    <div className={`vuln-severity ${vuln.severity}`}>{vuln.severity.toUpperCase()}</div>
                  </div>
                  <div className="vuln-details">
                    <div className="detail-row">
                      <span className="detail-label">Package:</span>
                      <span className="detail-value">{vuln.package}@{vuln.version}</span>
                    </div>
                    {vuln.cve && (
                      <div className="detail-row">
                        <span className="detail-label">CVE:</span>
                        <span className="detail-value">{vuln.cve}</span>
                      </div>
                    )}
                    {vuln.cwe && (
                      <div className="detail-row">
                        <span className="detail-label">CWE:</span>
                        <span className="detail-value">{vuln.cwe}</span>
                      </div>
                    )}
                    <div className="detail-row">
                      <span className="detail-label">Description:</span>
                      <span className="detail-value">{vuln.description}</span>
                    </div>
                    {vuln.upgradePath && vuln.upgradePath.length > 0 && (
                      <div className="detail-row">
                        <span className="detail-label">Upgrade Path:</span>
                        <span className="detail-value">{vuln.upgradePath.join(' → ')}</span>
                      </div>
                    )}
                    {vuln.fixedIn && vuln.fixedIn.length > 0 && (
                      <div className="detail-row">
                        <span className="detail-label">Fixed In:</span>
                        <span className="detail-value">{vuln.fixedIn.join(', ')}</span>
                      </div>
                    )}
                    {vuln.references && vuln.references.length > 0 && (
                      <div className="detail-row">
                        <span className="detail-label">References:</span>
                        <span className="detail-value">
                          {vuln.references.map((ref: string, i: number) => (
                            <a key={i} href={ref} target="_blank" rel="noopener noreferrer" style={{ color: '#00ffff', marginRight: '10px' }}>{ref}</a>
                          ))}
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        {result.dependencies && result.dependencies.length > 0 ? (
          <div className="dependencies-section" style={{ marginTop: '30px' }}>
            <h3 style={{ color: '#00ffff', marginBottom: '15px' }}>Dependencies</h3>
            {result.dependencies.map((dep: any, index: number) => (
              <div key={index} className="dep-card glass-card">
                <div className="dep-header">
                  <div className="dep-name">{dep.name}@{dep.version}</div>
                  {dep.vulnerabilities > 0 && (
                    <div className="vuln-count">{dep.vulnerabilities} vulnerabilities</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  );
};
