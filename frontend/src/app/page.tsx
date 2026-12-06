"use client";

import React, { useEffect, useState } from "react";
import Image from "next/image";
import { AnimatePresence, motion } from "framer-motion";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import {
  AlertCircle,
  CheckSquare,
  ChevronLeft,
  ChevronRight,
  History,
  LayoutDashboard,
  LifeBuoy,
  Loader2,
  LogOut,
  Search,
  ShieldCheck,
  Square,
  Upload,
  X,
} from "lucide-react";
import { api, type DashboardMetrics, type ScanResult, type User } from "@/services/api";
import { ScanResultView } from "@/components/ScanResultView";

type Tab = "scanner" | "dashboard" | "history" | "prevention";

const DEMO_SAMPLES: Record<string, { label: string; type: string; content: string }> = {
  recruitment: {
    label: "Fake Job Offer",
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
    label: "Lookalike URL",
    type: "url",
    content: "http://paypal-secure-verify.xyz/auth",
  },
  fake_offer: {
    label: "QR Prize Scam",
    type: "fake_offer",
    content:
      "Congratulations! You have won Rs 50,000 in our lucky draw. Scan QR code to receive money and enter your UPI PIN to unlock the prize.",
  },
};

const CHART_COLORS = ["#38bdf8", "#818cf8", "#f59e0b", "#f43f5e", "#10b981"];

export default function HomePage() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);

  const [activeTab, setActiveTab] = useState<Tab>("scanner");
  const [scanType, setScanType] = useState("auto");
  const [content, setContent] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);

  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [history, setHistory] = useState<
    Array<{
      scan_id: string;
      detected_type: string;
      created_at: string;
      preview: string;
      risk_score: number;
      risk_category: string;
    }>
  >([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyFilter, setHistoryFilter] = useState("all");
  const [playbooks, setPlaybooks] = useState<Record<string, string[]>>({});
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [tabError, setTabError] = useState<string | null>(null);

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
      api
        .getMetrics()
        .then((data) => {
          setTabError(null);
          setMetrics(data);
        })
        .catch((err) => setTabError(err instanceof Error ? err.message : "Failed to load dashboard"));
    } else if (activeTab === "history") {
      api
        .getHistory(historyPage, historyFilter)
        .then((res) => {
          setTabError(null);
          setHistory(res.items);
          setHistoryTotal(res.total);
        })
        .catch((err) => setTabError(err instanceof Error ? err.message : "Failed to load history"));
    } else if (activeTab === "prevention") {
      api
        .getPlaybooks()
        .then((res) => {
          setTabError(null);
          setPlaybooks(res.playbooks);
        })
        .catch((err) => setTabError(err instanceof Error ? err.message : "Failed to load playbooks"));
    }
  }, [user, activeTab, historyPage, historyFilter]);

  async function handleAuth(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);
    try {
      const u =
        authMode === "login"
          ? await api.login(email, password)
          : await api.register(email, fullName, password);
      setUser(u);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setAuthLoading(false);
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

  function toggleChecklistStep(key: string) {
    setCheckedSteps((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090D16]">
        <Loader2 className="h-6 w-6 animate-spin text-sky-400" />
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090D16] px-4">
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: "easeOut" }}
          className="w-full max-w-md rounded-2xl border border-slate-800/90 bg-[#0F1623] p-8 shadow-2xl"
        >
          <div className="mb-7 flex items-center gap-3.5">
            <Image
              src="/logo.png"
              alt="ScamShield AI Logo"
              width={44}
              height={44}
              className="rounded-xl object-cover ring-1 ring-slate-700"
            />
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">ScamShield AI</h1>
              <p className="text-xs text-slate-400">Digital Scam Detection & Prevention</p>
            </div>
          </div>

          <form onSubmit={handleAuth} className="space-y-4">
            {authMode === "register" && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-[#090D16] px-3.5 py-2.5 text-sm text-white placeholder-slate-600 focus:border-sky-500 focus:outline-none"
                  placeholder="Alex Mercer"
                />
              </div>
            )}
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-slate-800 bg-[#090D16] px-3.5 py-2.5 text-sm text-white placeholder-slate-600 focus:border-sky-500 focus:outline-none"
                placeholder="analyst@example.com"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-800 bg-[#090D16] px-3.5 py-2.5 text-sm text-white placeholder-slate-600 focus:border-sky-500 focus:outline-none"
                placeholder="••••••••"
              />
            </div>

            {authError && (
              <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{authError}</span>
              </div>
            )}

            <motion.button
              whileTap={{ scale: 0.985 }}
              type="submit"
              disabled={authLoading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 py-2.5 text-sm font-medium text-white transition hover:bg-sky-500 disabled:opacity-50"
            >
              {authLoading && <Loader2 className="h-4 w-4 animate-spin" />}
              {authMode === "login" ? "Sign In" : "Create Account"}
            </motion.button>
          </form>

          <div className="my-4 flex items-center gap-3">
            <div className="h-px flex-1 bg-slate-800" />
            <span className="text-[11px] uppercase tracking-wider text-slate-500">or</span>
            <div className="h-px flex-1 bg-slate-800" />
          </div>

          <motion.button
            whileTap={{ scale: 0.985 }}
            type="button"
            onClick={handleDemoLogin}
            disabled={demoLoading}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-[#090D16] py-2.5 text-sm font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800/60 disabled:opacity-50"
          >
            {demoLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4 text-sky-400" />}
            {demoLoading ? "Signing into Demo..." : "Try Demo Account (1-Click)"}
          </motion.button>

          <button
            type="button"
            onClick={() => {
              setAuthMode(authMode === "login" ? "register" : "login");
              setAuthError(null);
            }}
            className="mt-5 w-full text-center text-xs text-slate-400 transition hover:text-slate-200"
          >
            {authMode === "login" ? "Need an account? Register" : "Already registered? Sign In"}
          </button>
        </motion.div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#090D16]">
      {/* Top Navigation */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#0F1623]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <Image
              src="/logo.png"
              alt="ScamShield AI Logo"
              width={34}
              height={34}
              className="rounded-lg object-cover ring-1 ring-slate-700"
            />
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold tracking-tight text-white">ScamShield AI</span>
              <span className="hidden rounded border border-slate-800 bg-[#090D16] px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-400 sm:inline-block">
                Threat Intelligence
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#090D16] p-1">
            {[
              { id: "scanner", label: "Scanner", icon: Search },
              { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
              { id: "history", label: "History", icon: History },
              { id: "prevention", label: "Prevention", icon: LifeBuoy },
            ].map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setActiveTab(id as Tab)}
                className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === id
                    ? "bg-slate-800 text-white shadow-sm"
                    : "text-slate-400 hover:text-slate-200"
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
                setScanType("auto");
                setScanError(null);
                setTabError(null);
                setScanResult(null);
                setSelectedFile(null);
                setContent("");
              })
            }
            className="flex items-center gap-1.5 rounded-lg border border-slate-800 px-3 py-1.5 text-xs text-slate-400 transition hover:border-slate-700 hover:text-white"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-8">
        {tabError && (
          <div className="mb-6 flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{tabError}</span>
          </div>
        )}

        <AnimatePresence mode="wait">
          {activeTab === "scanner" && (
            <motion.div
              key="scanner"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.2 }}
              className="space-y-6"
            >
              <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
                <div className="mb-5 flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                  <div>
                    <h2 className="text-base font-semibold text-white">Universal Scam Scanner</h2>
                    <p className="text-xs text-slate-400">
                      Paste a message, URL, email, or recruitment offer—or upload a PDF/image offer letter.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="mr-1 text-[11px] text-slate-500">Samples:</span>
                    {Object.entries(DEMO_SAMPLES).map(([key, sample]) => (
                      <button
                        key={key}
                        type="button"
                        onClick={() => {
                          setSelectedFile(null);
                          setScanType(sample.type);
                          setContent(sample.content);
                        }}
                        className="rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-slate-600 hover:text-white"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>

                <form onSubmit={handleScan} className="space-y-4">
                  <div className="flex flex-wrap gap-1.5">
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
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                          scanType === cat.id
                            ? "border border-sky-500/40 bg-sky-500/10 text-sky-300"
                            : "border border-slate-800 bg-[#090D16] text-slate-400 hover:text-slate-200"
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
                    className="w-full rounded-lg border border-slate-800 bg-[#090D16] p-4 text-sm text-slate-100 placeholder-slate-600 focus:border-sky-500 focus:outline-none"
                  />

                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-2">
                      <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-dashed border-slate-700 bg-[#090D16] px-3.5 py-2 text-xs text-slate-300 transition hover:border-slate-500">
                        <Upload className="h-3.5 w-3.5 text-sky-400" />
                        <span>{selectedFile ? selectedFile.name : "Upload PDF / PNG / JPEG (max 5 MB)"}</span>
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
                      {selectedFile && (
                        <button
                          type="button"
                          onClick={() => setSelectedFile(null)}
                          title="Clear selected file"
                          className="rounded-lg border border-slate-800 bg-[#090D16] p-2 text-slate-400 hover:text-white"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>

                    <motion.button
                      whileTap={{ scale: 0.985 }}
                      type="submit"
                      disabled={scanning || (!content.trim() && !selectedFile)}
                      className="flex items-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-medium text-white transition hover:bg-sky-500 disabled:opacity-50"
                    >
                      {scanning && <Loader2 className="h-4 w-4 animate-spin" />}
                      {scanning ? "Analyzing..." : "Run Scam Analysis"}
                    </motion.button>
                  </div>

                  {scanError && (
                    <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
                      <AlertCircle className="h-4 w-4 shrink-0" />
                      <span>{scanError}</span>
                    </div>
                  )}
                </form>
              </div>

              {scanResult && <ScanResultView result={scanResult} />}
            </motion.div>
          )}

          {activeTab === "dashboard" && (
            <motion.div
              key="dashboard"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.2 }}
              className="space-y-6"
            >
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-5">
                  <div className="text-xs text-slate-400">Total Scans</div>
                  <div className="mt-1.5 text-3xl font-bold tabular-nums text-white">
                    {metrics?.total_scans ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-5">
                  <div className="text-xs text-slate-400">High-Risk Detections</div>
                  <div className="mt-1.5 text-3xl font-bold tabular-nums text-rose-400">
                    {metrics?.high_risk_detections ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-5">
                  <div className="text-xs text-slate-400">Active Categories</div>
                  <div className="mt-1.5 text-3xl font-bold tabular-nums text-sky-400">
                    {metrics?.categories.length ?? 0}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-5">
                  <div className="text-xs text-slate-400">Recent Scans</div>
                  <div className="mt-1.5 text-3xl font-bold tabular-nums text-slate-200">
                    {metrics?.recent_scans.length ?? 0}
                  </div>
                </div>
              </div>

              <div className="grid gap-6 lg:grid-cols-2">
                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
                  <h3 className="mb-4 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Scans by Category
                  </h3>
                  {!metrics || metrics.categories.length === 0 ? (
                    <p className="py-12 text-center text-sm text-slate-500">
                      No scan data yet. Run an analysis in the Scanner tab.
                    </p>
                  ) : (
                    <div className="h-56 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={metrics.categories}>
                          <XAxis dataKey="category" stroke="#64748b" fontSize={12} />
                          <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: "#090D16",
                              border: "1px solid #1e293b",
                              borderRadius: "8px",
                              fontSize: "12px",
                            }}
                          />
                          <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                            {metrics.categories.map((_, idx) => (
                              <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
                  <h3 className="mb-4 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Recent Activity
                  </h3>
                  {!metrics || metrics.recent_scans.length === 0 ? (
                    <p className="py-12 text-center text-sm text-slate-500">
                      No recent activity recorded.
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {metrics.recent_scans.map((s) => (
                        <button
                          key={s.scan_id}
                          onClick={() => {
                            api.getScanDetail(s.scan_id).then((res) => {
                              setScanResult(res);
                              setActiveTab("scanner");
                            });
                          }}
                          className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-[#090D16] px-4 py-3 text-left transition hover:border-slate-700"
                        >
                          <div>
                            <div className="text-xs font-medium uppercase text-sky-400">
                              {s.detected_type.replace("_", " ")}
                            </div>
                            <div className="text-xs text-slate-500">
                              {new Date(s.created_at).toLocaleString()}
                            </div>
                          </div>
                          <div className="text-right">
                            <div className="text-sm font-semibold tabular-nums text-white">
                              {s.risk_score}/100
                            </div>
                            <div className="text-[11px] text-slate-400">{s.risk_category}</div>
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </motion.div>
          )}

          {activeTab === "history" && (
            <motion.div
              key="history"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.2 }}
              className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6"
            >
              <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-base font-semibold text-white">Scan History</h2>
                <div className="flex flex-wrap gap-1.5">
                  {["all", "phishing", "url", "recruitment", "email", "fake_offer"].map((f) => (
                    <button
                      key={f}
                      onClick={() => {
                        setHistoryFilter(f);
                        setHistoryPage(1);
                      }}
                      className={`rounded-md px-2.5 py-1 text-xs capitalize transition ${
                        historyFilter === f
                          ? "border border-sky-500/40 bg-sky-500/10 text-sky-300"
                          : "border border-slate-800 bg-[#090D16] text-slate-400 hover:text-white"
                      }`}
                    >
                      {f.replace("_", " ")}
                    </button>
                  ))}
                </div>
              </div>

              {history.length === 0 ? (
                <p className="py-10 text-center text-sm text-slate-500">
                  No scans recorded for this filter.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {history.map((item) => (
                    <button
                      key={item.scan_id}
                      onClick={() => {
                        api.getScanDetail(item.scan_id).then((res) => {
                          setScanResult(res);
                          setActiveTab("scanner");
                        });
                      }}
                      className="flex w-full items-center justify-between gap-4 rounded-lg border border-slate-800 bg-[#090D16] p-4 text-left transition hover:border-slate-700"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="text-xs font-medium uppercase text-sky-400">
                          {item.detected_type.replace("_", " ")}
                        </div>
                        <div className="truncate text-sm text-slate-200">{item.preview}</div>
                      </div>
                      <div className="shrink-0 text-right">
                        <div className="text-base font-bold tabular-nums text-white">
                          {item.risk_score}/100
                        </div>
                        <div className="text-xs text-slate-400">{item.risk_category}</div>
                      </div>
                    </button>
                  ))}
                </div>
              )}

              {historyTotal > 15 && (
                <div className="mt-5 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
                  <span>
                    Page {historyPage} of {Math.ceil(historyTotal / 15)}
                  </span>
                  <div className="flex gap-2">
                    <button
                      disabled={historyPage <= 1}
                      onClick={() => setHistoryPage((p) => p - 1)}
                      className="flex items-center gap-1 rounded border border-slate-800 px-2.5 py-1 hover:text-white disabled:opacity-40"
                    >
                      <ChevronLeft className="h-3.5 w-3.5" /> Prev
                    </button>
                    <button
                      disabled={historyPage * 15 >= historyTotal}
                      onClick={() => setHistoryPage((p) => p + 1)}
                      className="flex items-center gap-1 rounded border border-slate-800 px-2.5 py-1 hover:text-white disabled:opacity-40"
                    >
                      Next <ChevronRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </motion.div>
          )}

          {activeTab === "prevention" && (
            <motion.div
              key="prevention"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.2 }}
              className="grid gap-5 md:grid-cols-2"
            >
              {Object.entries(playbooks).map(([key, steps]) => {
                const completedCount = steps.filter((_, idx) => checkedSteps[`${key}:${idx}`]).length;
                return (
                  <div key={key} className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
                    <div className="mb-4 flex items-center justify-between">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-sky-400">
                        If you {key.replace("_", " ")}
                      </h3>
                      <span className="text-xs tabular-nums text-slate-500">
                        {completedCount}/{steps.length} done
                      </span>
                    </div>
                    <ul className="space-y-2.5 text-sm">
                      {steps.map((s, idx) => {
                        const stepKey = `${key}:${idx}`;
                        const done = !!checkedSteps[stepKey];
                        return (
                          <li key={idx}>
                            <button
                              type="button"
                              onClick={() => toggleChecklistStep(stepKey)}
                              className={`flex w-full items-start gap-2.5 rounded-lg border p-2.5 text-left transition ${
                                done
                                  ? "border-emerald-500/20 bg-emerald-500/5 text-slate-400 line-through"
                                  : "border-slate-800 bg-[#090D16] text-slate-300 hover:border-slate-700"
                              }`}
                            >
                              {done ? (
                                <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                              ) : (
                                <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                              )}
                              <span>{s}</span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                );
              })}
            </motion.div>
          )}
        </AnimatePresence>
      </main>
    </div>
  );
}
