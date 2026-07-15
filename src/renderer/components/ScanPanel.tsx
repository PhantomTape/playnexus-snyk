import React, { useState } from 'react';
import './ScanPanel.css';

interface ScanPanelProps {
  onScanStart: (options: any) => void;
  onScanStop: () => void;
  isScanning: boolean;
  progress: number;
}

export const ScanPanel: React.FC<ScanPanelProps> = ({ onScanStart, onScanStop, isScanning, progress }) => {
  const [target, setTarget] = useState('.');
  const [file, setFile] = useState('');
  const [severity, setSeverity] = useState<string[]>([]);
  const [packageManager, setPackageManager] = useState('npm');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (isScanning) {
      onScanStop();
    } else {
      onScanStart({
        target: target || '.',
        file: file || undefined,
        severity: severity.length > 0 ? severity : undefined,
        packageManager: packageManager !== 'npm' ? packageManager : undefined,
        json: true
      });
    }
  };

  const toggleSeverity = (sev: string) => {
    setSeverity(prev => 
      prev.includes(sev) 
        ? prev.filter(s => s !== sev)
        : [...prev, sev]
    );
  };

  return (
    <div className="scan-panel glass-panel">
      <h2 className="panel-title">Snyk Configuration</h2>
      <form onSubmit={handleSubmit} className="scan-form">
        <div className="form-group">
          <label className="form-label">Target Path</label>
          <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="." className="glass-input neon-input" disabled={isScanning} />
        </div>
        <div className="form-group">
          <label className="form-label">Manifest File (optional)</label>
          <input type="text" value={file} onChange={(e) => setFile(e.target.value)} placeholder="package.json, requirements.txt, etc." className="glass-input neon-input" disabled={isScanning} />
        </div>
        <div className="form-group">
          <label className="form-label">Package Manager</label>
          <select value={packageManager} onChange={(e) => setPackageManager(e.target.value)} className="glass-input neon-input" disabled={isScanning}>
            <option value="npm">npm</option>
            <option value="yarn">yarn</option>
            <option value="pip">pip</option>
            <option value="maven">Maven</option>
            <option value="gradle">Gradle</option>
            <option value="sbt">sbt</option>
            <option value="composer">Composer</option>
            <option value="nuget">NuGet</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label">Severity Threshold</label>
          <div className="checkbox-group">
            {['critical', 'high', 'medium', 'low'].map(sev => (
              <label key={sev} className="checkbox-label">
                <input type="checkbox" checked={severity.includes(sev)} onChange={() => toggleSeverity(sev)} disabled={isScanning} className="neon-checkbox" />
                <span>{sev}</span>
              </label>
            ))}
          </div>
        </div>
        {isScanning && (
          <div className="progress-container">
            <div className="progress-bar">
              <div className="progress-fill" style={{ width: `${progress}%` }}></div>
            </div>
            <span className="progress-text">{progress}%</span>
          </div>
        )}
        <button type="submit" className={`scan-button neon-button ${isScanning ? 'pulsing' : ''}`}>
          {isScanning ? 'Stop Scan' : 'Start Snyk Scan'}
        </button>
      </form>
    </div>
  );
};
