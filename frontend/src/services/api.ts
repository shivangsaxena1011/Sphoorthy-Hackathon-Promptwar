const DEFAULT_PROD_API = "https://sphoorthy-hackathon-promptwar-1.onrender.com";

function getApiBase(): string {
  if (process.env.NEXT_PUBLIC_API_URL) {
    return process.env.NEXT_PUBLIC_API_URL.replace(/\/$/, "");
  }
  if (typeof window !== "undefined" && !["localhost", "127.0.0.1"].includes(window.location.hostname)) {
    return DEFAULT_PROD_API;
  }
  return "http://localhost:8000";
}

const TOKEN_STORAGE_KEY = "scamshield_session_token";

function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

function setStoredToken(token?: string | null): void {
  if (typeof window === "undefined") return;
  if (token) {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  access_token?: string | null;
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
  const apiBase = getApiBase();
  const token = getStoredToken();
  let res: Response;
  try {
    res = await fetch(`${apiBase}${path}`, {
      ...init,
      credentials: "include",
      headers: {
        ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(init?.headers || {}),
      },
    });
  } catch {
    throw new Error(`Unable to reach backend at ${apiBase}. If using Render free tier, wait 30s for cold start and retry.`);
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
    const msg =
      typeof err.detail === "string"
        ? err.detail
        : Array.isArray(err.detail) && err.detail[0]?.msg
          ? String(err.detail[0].msg)
          : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  register: async (email: string, full_name: string, password: string) => {
    const user = await request<User>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    });
    if (user.access_token) setStoredToken(user.access_token);
    return user;
  },
  login: async (email: string, password: string) => {
    const user = await request<User>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    if (user.access_token) setStoredToken(user.access_token);
    return user;
  },
  demoLogin: async () => {
    const user = await request<User>("/api/auth/demo", { method: "POST" });
    if (user.access_token) setStoredToken(user.access_token);
    return user;
  },
  logout: async () => {
    try {
      return await request<{ status: string }>("/api/auth/logout", { method: "POST" });
    } finally {
      setStoredToken(null);
    }
  },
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
