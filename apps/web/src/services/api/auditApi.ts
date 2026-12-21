import { apiRequest } from './client';

export interface PageScanResult {
  url: string;
  status_code: number;
  weight_kb: number;
  dom_elements: number;
  http_requests: number;
  eco_score: number;
  eco_grade: string;
  gco2: number;
  water_cl: number;
}

export interface AuditReport {
  audit_id?: string;
  domain: string;
  scanned_at: string;
  pages_scanned: number;
  scan_duration_ms?: number;
  security_score: number;
  security_grade: string;
  eco_index_score: number;
  eco_index_grade: string;
  avg_gco2_grams: number;
  avg_water_cl?: number;
  ownership_verified: boolean;
  detected_tech: Array<{ name: string; version?: string; category: string }>;
  cve_warnings: Array<{ cve_id: string; title: string; severity: string; score: number }>;
  security_headers: Record<string, string>;
  headers_analysis: Array<{ name: string; status: 'present' | 'missing' | 'weak'; recommendation?: string }>;
  dns_checks: Record<string, boolean>;
  dns_analysis: Record<string, any>;
  pages: PageScanResult[];
  verification_token?: string;
  guided_remediation_snippets?: Record<string, string>;
  posture_drift?: {
    has_drift: boolean;
    previous_score: number;
    current_score: number;
    delta: number;
    drifted_reasons?: string[];
  };
}

export interface PostureSchedule {
  domain: string;
  interval_hours: number;
  enabled: boolean;
  last_run_at?: string;
  next_run_at?: string;
  last_score?: number;
  drift_detected?: boolean;
}

export interface DnsChallengeResponse {
  domain: string;
  token: string;
  record_name: string;
  record_type: string;
  expected_value: string;
  message?: string;
}

export interface DetectedComponent {
  name: string;
  category: string;
  version: string;
  source: string;
}

export interface ServerUpdateItem {
  cve_id: string;
  component: string;
  detected_version: string;
  severity: string;
  cvss: string;
  title: string;
  affected_versions: string;
  remediation: string;
  coverage_status: string;
  blocked_by_aegis: boolean;
  advisory_url?: string;
  published_at?: string;
}

export interface ServerDomainPosture {
  domain: string;
  security_score: number;
  security_grade: string;
  eco_score: number;
  eco_grade: string;
  pqc_ready: boolean;
  cve_count: number;
  scanned_at: string;
}

export interface ServerPostureReport {
  node_id: string;
  hostname: string;
  ip: string;
  provider: string;
  os_info: string;
  kernel_version: string;
  status: string;
  health_score: number;
  posture_status: 'UP_TO_DATE' | 'UPDATES_RECOMMENDED' | 'ACTION_REQUIRED';
  components: DetectedComponent[];
  updates_required: ServerUpdateItem[];
  critical_updates: number;
  high_updates: number;
  monitored_domains: string[];
  domains_posture: ServerDomainPosture[];
  last_seen_at: string;
}

export interface VerifyOwnershipResponse {
  verified: boolean;
  verification_method?: string;
  contract_sha256?: string;
  audit?: AuditReport;
  deep_findings?: any[];
  message?: string;
}

export const auditApi = {
  async getLatestAudit(domain?: string) {
    const q = domain ? `?domain=${encodeURIComponent(domain)}` : '';
    return apiRequest<{ has_audit: boolean; audit: AuditReport }>(`/api/v1/audit/latest${q}`, { method: 'GET' });
  },

  async runPassiveScan(domain: string) {
    return apiRequest<{ status: string; audit: AuditReport }>('/api/v1/audit/passive-scan', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }, 60000);
  },

  async getPostureSchedules() {
    return apiRequest<{ status: string; schedules: PostureSchedule[] }>('/api/v1/audit/schedule', {
      method: 'GET',
    });
  },

  async upsertPostureSchedule(domain: string, intervalHours: number, enabled = true) {
    return apiRequest<{ status: string; schedule: PostureSchedule; audit?: AuditReport }>('/api/v1/audit/schedule', {
      method: 'POST',
      body: JSON.stringify({ domain, interval_hours: intervalHours, enabled }),
    }, 60000);
  },

  async getServersPosture() {
    return apiRequest<{ status: string; servers: ServerPostureReport[]; count: number }>('/api/v1/audit/servers-posture', {
      method: 'GET',
    });
  },

  async updateServerDomains(nodeId: string, domains: string[], scanNow = true) {
    return apiRequest<{ status: string; node_id: string; monitored_domains: string[] }>('/api/v1/audit/server-domains', {
      method: 'POST',
      body: JSON.stringify({ node_id: nodeId, domains, scan_now: scanNow }),
    }, 60000);
  },

  async requestVerification(domain: string, email: string, company?: string) {
    return apiRequest<DnsChallengeResponse>('/api/v1/audit/request-verification', {
      method: 'POST',
      body: JSON.stringify({ domain, email, company }),
    }, 15000);
  },

  async verifyOwnership(domain: string, email: string, contractAccepted: boolean) {
    return apiRequest<VerifyOwnershipResponse>('/api/v1/audit/verify-ownership', {
      method: 'POST',
      body: JSON.stringify({ domain, email, contract_accepted: contractAccepted }),
    }, 60000);
  },
};
