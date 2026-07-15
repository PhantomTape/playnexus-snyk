export interface SnykResult {
  id: string;
  target: string;
  startTime: Date;
  endTime?: Date;
  duration?: number;
  vulnerabilities: SnykVulnerability[];
  dependencies: DependencyInfo[];
  status: 'running' | 'completed' | 'stopped' | 'error';
  progress: number;
  error?: string;
}

export interface SnykVulnerability {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  package: string;
  version: string;
  cve?: string;
  cwe?: string;
  description: string;
  upgradePath?: string[];
  fixedIn?: string[];
  references?: string[];
  timestamp: Date;
}

export interface DependencyInfo {
  name: string;
  version: string;
  vulnerabilities: number;
  timestamp: Date;
}

export interface SnykOptions {
  target: string;
  file?: string;
  severity?: string[];
  packageManager?: string;
  json?: boolean;
  verbose?: boolean;
}

