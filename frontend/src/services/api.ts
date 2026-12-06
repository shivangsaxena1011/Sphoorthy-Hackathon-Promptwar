const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
}

export interface EvidenceItem {
  evidence_type: string;
  snippet: string;
  location?: string | null;
}

export interface RiskIndicator {
  indicator_id: string;
  name: string;
  severity: "low" | "medium" | "high" | "critical";
  detection_method: string;
  source: string;
  reliability: string;
  explanation: string;
  score_contribution: number;
  evidence: EvidenceItem[];
}

export interface ThreatIntelCheck {
  provider: string;
  checked_at: string;
  check_status: "completed" | "unavailable" | "error" | "inconclusive";
  match_status: "threat_detected" | "no_threat_detected" | "inconclusive" | "unknown";
  relevant_evidence?: string | null;
  provider_reference?: string | null;
  failure_reason?: string | null;
}

export interface Explanation {
  what_was_analyzed: string;
  suspicious_indicators_summary: string;
  supporting_evidence_summary: string;
  why_it_matters: string;
  what_could_not_be_verified: string[];
  recommended_next_steps: string[];
  ai_provider_used?: string | null;
}

export interface ScanResult {
  schema_version: string;
  scan_id: string;
  scan_type: string;
  detected_type: string;
  timestamp: string;
  risk_score: number;
  risk_category: "Low Risk" | "Caution" | "Moderate Risk" | "High Risk" | "Critical Risk" | "Inconclusive";
  confidence: number;
  evidence_reliability: "high" | "medium" | "low";
  verification_status: string;
  executive_summary: string;
  detected_indicators: RiskIndicator[];
  unverified_claims: string[];
  recommended_actions: string[];
  intelligence_sources: ThreatIntelCheck[];
  explanation: Explanation;
}

export interface DashboardMetrics {
  total_scans: number;
  high_risk_detections: number;
  categories: { category: string; count: number }[];
  risk_distribution: { risk_category: string; count: number }[];
  recent_scans: {
    scan_id: string;
    detected_type: string;
    risk_score: number;
    risk_category: string;
    created_at: string;
  }[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
    throw new Error(err.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  register: (email: string, full_name: string, password: string) =>
    request<User>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    }),
  login: (email: string, password: string) =>
    request<User>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  logout: () => request<{ status: string }>("/api/auth/logout", { method: "POST" }),
  me: () => request<User>("/api/auth/me"),
  analyzeText: (content: string, scan_type: string) =>
    request<ScanResult>("/api/scans/analyze", {
      method: "POST",
      body: JSON.stringify({ content, scan_type }),
    }),
  uploadDocument: (file: File, scan_type: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("scan_type", scan_type);
    return request<ScanResult>("/api/scans/upload", { method: "POST", body: form });
  },
  getHistory: (page = 1, scanType = "all") =>
    request<{ total: number; items: Array<{ scan_id: string; detected_type: string; created_at: string; preview: string; risk_score: number; risk_category: string }> }>(
      `/api/scans/history?page=${page}&scan_type=${encodeURIComponent(scanType)}`
    ),
  getScanDetail: (scanId: string) => request<ScanResult>(`/api/scans/${scanId}`),
  getMetrics: () => request<DashboardMetrics>("/api/dashboard/metrics"),
  getPlaybooks: () => request<{ playbooks: Record<string, string[]> }>("/api/incidents/playbooks"),
};
