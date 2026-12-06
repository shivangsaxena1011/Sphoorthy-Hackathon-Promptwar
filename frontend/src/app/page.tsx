"use client";

import React, { useEffect, useState } from "react";
import {
  Shield,
  Search,
  LayoutDashboard,
  History,
  LifeBuoy,
  LogOut,
  Upload,
  AlertCircle,
  Loader2,
} from "lucide-react";
import { api, type DashboardMetrics, type ScanResult, type User } from "@/services/api";
import { ScanResultView } from "@/components/ScanResultView";

type Tab = "scanner" | "dashboard" | "history" | "prevention";

const DEMO_SAMPLES: Record<string, { label: string; type: string; content: string }> = {
  recruitment: {
    label: "Fake Recruitment Offer",
    type: "recruitment",
    content:
      "Congratulations! You are selected for Software Engineer at TechNova Solutions with direct joining and no interview. Please pay a refundable registration fee of Rs 2500 to hr.technova.hiring@gmail.com to receive your offer letter.",
  },
  phishing: {
    label: "Bank KYC Phishing",
    type: "phishing",
    content:
      "URGENT: Your SBI bank account will be suspended within 24 hours due to incomplete KYC update. Share your OTP and verify your password immediately at http://sbi-kyc-update.xyz/login",
  },
  url: {
    label: "Suspicious Lookalike URL",
    type: "url",
    content: "http://paypal-secure-verify.xyz/auth",
  },
  fake_offer: {
    label: "Fake QR / Prize Scam",
    type: "fake_offer",
    content:
      "Congratulations! You have won Rs 50,000 in our lucky draw. Scan QR code to receive money and enter your UPI PIN to unlock the prize.",
  },
};

export default function HomePage() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [demoLoading, setDemoLoading] = useState(false);

  const [activeTab, setActiveTab] = useState<Tab>("scanner");
  const [scanType, setScanType] = useState("auto");
  const [content, setContent] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);

  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [history, setHistory] = useState<Array<{ scan_id: string; detected_type: string; created_at: string; preview: string; risk_score: number; risk_category: string }>>([]);
  const [playbooks, setPlaybooks] = useState<Record<string, string[]>>({});

  useEffect(() => {
    api
      .me()
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (!user) return;
    if (activeTab === "dashboard") {
      api.getMetrics().then(setMetrics).catch(() => {});
    } else if (activeTab === "history") {
      api.getHistory(1).then((res) => setHistory(res.items)).catch(() => {});
    } else if (activeTab === "prevention") {
      api.getPlaybooks().then((res) => setPlaybooks(res.playbooks)).catch(() => {});
    }
  }, [user, activeTab]);

  async function handleAuth(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    try {
      const u =
        authMode === "login"
          ? await api.login(email, password)
          : await api.register(email, fullName, password);
      setUser(u);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
    }
  }

  async function handleDemoLogin() {
    setAuthError(null);
    setDemoLoading(true);
    try {
      const u = await api.demoLogin();
      setUser(u);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Demo login failed");
    } finally {
      setDemoLoading(false);
    }
  }

  async function handleScan(e: React.FormEvent) {
    e.preventDefault();
    setScanError(null);
    setScanning(true);
    try {
      const res = selectedFile
        ? await api.uploadDocument(selectedFile, scanType === "auto" ? "recruitment" : scanType)
        : await api.analyzeText(content, scanType);
      setScanResult(res);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanning(false);
    }
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060913]">
        <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060913] px-4">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0B1120] p-8 shadow-2xl">
          <div className="mb-6 flex items-center gap-3">
            <img
              src="/logo.png"
              alt="ScamShield AI Logo"
              className="h-11 w-11 rounded-xl object-cover ring-1 ring-cyan-500/30 shadow-lg shadow-cyan-500/10"
            />
            <div>
              <h1 className="text-xl font-bold text-white">ScamShield AI</h1>
              <p className="text-xs text-slate-400">Detect, Explain & Prevent Digital Scams</p>
            </div>
          </div>

          <form onSubmit={handleAuth} className="space-y-4">
            {authMode === "register" && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-[#060913] px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  placeholder="Alex Mercer"
                />
              </div>
            )}
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-[#060913] px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                placeholder="analyst@scamshield.local"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-[#060913] px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
                placeholder="••••••••"
              />
            </div>
            {authError && (
              <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
                <AlertCircle className="h-4 w-4 shrink-0" />
                {authError}
              </div>
            )}
            <button
              type="submit"
              className="w-full rounded-xl bg-gradient-to-r from-violet-600 to-cyan-600 py-2.5 text-sm font-semibold text-white transition hover:opacity-90"
            >
              {authMode === "login" ? "Sign In" : "Create Account"}
            </button>
          </form>

          <div className="mt-4">
            <button
              type="button"
              onClick={handleDemoLogin}
              disabled={demoLoading}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 py-2.5 text-sm font-medium text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-50"
            >
              {demoLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Shield className="h-4 w-4" />}
              {demoLoading ? "Signing into Demo..." : "Try Demo Account (1-Click)"}
            </button>
          </div>

          <button
            type="button"
            onClick={() => {
              setAuthMode(authMode === "login" ? "register" : "login");
              setAuthError(null);
            }}
            className="mt-4 w-full text-center text-xs text-slate-400 hover:text-cyan-400"
          >
            {authMode === "login" ? "Need an account? Register" : "Already registered? Sign In"}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#060913]">
      {/* Top Navigation */}
      <header className="border-b border-slate-800/80 bg-[#0B1120]/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3.5">
          <div className="flex items-center gap-3">
            <img
              src="/logo.png"
              alt="ScamShield AI Logo"
              className="h-9 w-9 rounded-xl object-cover ring-1 ring-cyan-500/30"
            />
            <div>
              <span className="text-base font-bold text-white">ScamShield AI</span>
              <span className="ml-2 rounded bg-slate-800 px-2 py-0.5 text-[10px] uppercase tracking-wider text-cyan-300">
                Intelligence Platform
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-1">
            {[
              { id: "scanner", label: "Scanner", icon: Search },
              { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
              { id: "history", label: "History", icon: History },
              { id: "prevention", label: "Prevention", icon: LifeBuoy },
            ].map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setActiveTab(id as Tab)}
                className={`flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === id ? "bg-slate-800 text-cyan-300" : "text-slate-400 hover:text-white"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            ))}
          </nav>

          <button
            onClick={() =>
              api.logout().then(() => {
                setUser(null);
                setAuthMode("login");
                setEmail("");
                setFullName("");
                setPassword("");
                setAuthError(null);
                setActiveTab("scanner");
                setScanResult(null);
              })
            }
            className="flex items-center gap-1.5 rounded-lg border border-slate-800 px-3 py-1.5 text-xs text-slate-400 hover:text-white"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-8">
        {activeTab === "scanner" && (
          <div className="space-y-8">
            <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-white">Universal Scam Scanner</h2>
                  <p className="text-xs text-slate-400">
                    Analyze suspicious messages, URLs, emails, recruitment offers, or upload PDF/image offer letters.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(DEMO_SAMPLES).map(([key, sample]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => {
                        setSelectedFile(null);
                        setScanType(sample.type);
                        setContent(sample.content);
                      }}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
                    >
                      Demo: {sample.label}
                    </button>
                  ))}
                </div>
              </div>

              <form onSubmit={handleScan} className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {[
                    { id: "auto", label: "Auto-Detect" },
                    { id: "phishing", label: "Phishing / SMS" },
                    { id: "url", label: "URL / Website" },
                    { id: "recruitment", label: "Recruitment Offer" },
                    { id: "email", label: "Email / .eml" },
                    { id: "fake_offer", label: "Fake Offer / QR" },
                  ].map((cat) => (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setScanType(cat.id)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                        scanType === cat.id
                          ? "bg-violet-600/20 text-violet-300 border border-violet-500/40"
                          : "border border-slate-800 bg-[#060913] text-slate-400 hover:text-white"
                      }`}
                    >
                      {cat.label}
                    </button>
                  ))}
                </div>

                <textarea
                  rows={5}
                  value={content}
                  onChange={(e) => {
                    setContent(e.target.value);
                    if (e.target.value) setSelectedFile(null);
                  }}
                  placeholder="Paste suspicious text, URL, email headers + body, or recruitment offer here..."
                  className="w-full rounded-xl border border-slate-800 bg-[#060913] p-4 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />

                <div className="flex flex-wrap items-center justify-between gap-4">
                  <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-dashed border-slate-700 bg-[#060913] px-4 py-2 text-xs text-slate-300 hover:border-cyan-500/50">
                    <Upload className="h-4 w-4 text-cyan-400" />
                    {selectedFile ? selectedFile.name : "Upload PDF / PNG / JPEG (max 5 MB)"}
                    <input
                      type="file"
                      accept=".pdf,image/png,image/jpeg"
                      className="hidden"
                      onChange={(e) => {
                        const f = e.target.files?.[0] || null;
                        setSelectedFile(f);
                      }}
                    />
                  </label>

                  <button
                    type="submit"
                    disabled={scanning || (!content.trim() && !selectedFile)}
                    className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-violet-600 to-cyan-600 px-6 py-2.5 text-sm font-semibold text-white transition hover:opacity-90 disabled:opacity-50"
                  >
                    {scanning && <Loader2 className="h-4 w-4 animate-spin" />}
                    {scanning ? "Analyzing..." : "Run Scam Analysis"}
                  </button>
                </div>

                {scanError && (
                  <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
                    <AlertCircle className="h-4 w-4 shrink-0" />
                    {scanError}
                  </div>
                )}
              </form>
            </div>

            {scanResult && <ScanResultView result={scanResult} />}
          </div>
        )}

        {activeTab === "dashboard" && (
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-5">
                <div className="text-xs text-slate-400">Total Scans</div>
                <div className="mt-1 text-3xl font-bold text-white">{metrics?.total_scans ?? 0}</div>
              </div>
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-5">
                <div className="text-xs text-slate-400">High-Risk Detections</div>
                <div className="mt-1 text-3xl font-bold text-rose-400">{metrics?.high_risk_detections ?? 0}</div>
              </div>
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-5">
                <div className="text-xs text-slate-400">Active Categories</div>
                <div className="mt-1 text-3xl font-bold text-cyan-400">{metrics?.categories.length ?? 0}</div>
              </div>
              <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-5">
                <div className="text-xs text-slate-400">Recent Scans</div>
                <div className="mt-1 text-3xl font-bold text-violet-400">{metrics?.recent_scans.length ?? 0}</div>
              </div>
            </div>
          </div>
        )}

        {activeTab === "history" && (
          <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
            <h2 className="mb-4 text-lg font-semibold text-white">Scan History</h2>
            {history.length === 0 ? (
              <p className="text-sm text-slate-400">No scans recorded yet. Run your first scan in the Scanner tab.</p>
            ) : (
              <div className="space-y-3">
                {history.map((item) => (
                  <div
                    key={item.scan_id}
                    onClick={() => {
                      api.getScanDetail(item.scan_id).then((res) => {
                        setScanResult(res);
                        setActiveTab("scanner");
                      });
                    }}
                    className="flex cursor-pointer items-center justify-between rounded-xl border border-slate-800 bg-[#060913] p-4 hover:border-cyan-500/40"
                  >
                    <div className="space-y-1">
                      <div className="text-xs font-semibold uppercase text-cyan-300">{item.detected_type}</div>
                      <div className="text-sm text-slate-200">{item.preview}</div>
                    </div>
                    <div className="text-right">
                      <div className="text-lg font-bold text-white">{item.risk_score}/100</div>
                      <div className="text-xs text-slate-400">{item.risk_category}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === "prevention" && (
          <div className="grid gap-6 md:grid-cols-2">
            {Object.entries(playbooks).map(([key, steps]) => (
              <div key={key} className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
                <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-cyan-300">
                  If you {key.replace("_", " ")}
                </h3>
                <ul className="space-y-2 text-sm text-slate-300">
                  {steps.map((s, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-violet-400" />
                      <span>{s}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </main>
    </div>
  );
}
