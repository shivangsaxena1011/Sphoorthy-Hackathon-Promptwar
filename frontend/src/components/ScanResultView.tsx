"use client";

import React from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, ShieldCheck, ExternalLink } from "lucide-react";
import type { ScanResult } from "@/services/api";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  high: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  medium: "border-yellow-500/40 bg-yellow-500/10 text-yellow-300",
  low: "border-cyan-500/40 bg-cyan-500/10 text-cyan-300",
};

const RISK_BADGE: Record<string, string> = {
  "Critical Risk": "bg-rose-500/20 text-rose-300 border-rose-500/40",
  "High Risk": "bg-amber-500/20 text-amber-300 border-amber-500/40",
  "Moderate Risk": "bg-yellow-500/20 text-yellow-300 border-yellow-500/40",
  Caution: "bg-cyan-500/20 text-cyan-300 border-cyan-500/40",
  "Low Risk": "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
  Inconclusive: "bg-slate-500/20 text-slate-300 border-slate-500/40",
};

export function ScanResultView({ result }: { result: ScanResult }) {
  return (
    <div className="space-y-6">
      {/* Top Summary Card */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center gap-3">
              <span className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${RISK_BADGE[result.risk_category] || RISK_BADGE.Inconclusive}`}>
                {result.risk_score >= 60 ? <ShieldAlert className="h-3.5 w-3.5" /> : <ShieldCheck className="h-3.5 w-3.5" />}
                {result.risk_category}
              </span>
              <span className="rounded-full border border-slate-700 bg-slate-800/70 px-2.5 py-0.5 text-xs uppercase tracking-wider text-slate-300">
                {result.detected_type.replace("_", " ")}
              </span>
            </div>
            <h2 className="text-xl font-semibold text-white">{result.executive_summary}</h2>
            <p className="text-sm text-slate-400">{result.explanation.why_it_matters}</p>
          </div>

          <div className="flex items-center gap-6 rounded-xl border border-slate-800 bg-[#060913] px-5 py-3">
            <div className="text-center">
              <div className="text-3xl font-bold text-white">{result.risk_score}</div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Risk Score</div>
            </div>
            <div className="h-10 w-px bg-slate-800" />
            <div className="space-y-1 text-xs">
              <div className="text-slate-400">
                Model Confidence: <span className="font-semibold text-cyan-300">{Math.round(result.confidence * 100)}%</span>
              </div>
              <div className="text-slate-400">
                Evidence Reliability: <span className="font-semibold capitalize text-violet-300">{result.evidence_reliability}</span>
              </div>
              <div className="text-slate-400">
                Verification: <span className="font-semibold capitalize text-slate-200">{result.verification_status.replace("_", " ")}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Indicators & Evidence */}
      <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
        <h3 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-300">
          Detected Indicators & Evidence ({result.detected_indicators.length})
        </h3>
        {result.detected_indicators.length === 0 ? (
          <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-[#060913] p-4 text-sm text-slate-400">
            <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            No deterministic scam indicators were triggered. Always verify sensitive requests independently.
          </div>
        ) : (
          <div className="space-y-3">
            {result.detected_indicators.map((ind) => (
              <div key={ind.indicator_id} className="rounded-xl border border-slate-800 bg-[#060913] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${SEVERITY_COLORS[ind.severity] || SEVERITY_COLORS.low}`}>
                      {ind.severity}
                    </span>
                    <span className="font-medium text-white">{ind.name}</span>
                  </div>
                  <span className="text-xs text-slate-400">
                    +{ind.score_contribution} pts · {ind.source} ({ind.detection_method})
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-300">{ind.explanation}</p>
                {ind.evidence.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-2">
                    {ind.evidence.map((ev, idx) => (
                      <code key={idx} className="rounded bg-slate-900 px-2 py-1 text-xs text-cyan-300 border border-slate-800">
                        {ev.evidence_type}: &ldquo;{ev.snippet}&rdquo;
                      </code>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Verification Limitations & Threat Intel Provenance */}
      <div className="grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-300">
            <Info className="h-4 w-4 text-violet-400" /> What Could Not Be Verified
          </h3>
          {result.explanation.what_could_not_be_verified.length === 0 ? (
            <p className="text-sm text-slate-400">No unverified external claims flagged.</p>
          ) : (
            <ul className="space-y-2 text-sm text-slate-300">
              {result.explanation.what_could_not_be_verified.map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          )}

          {result.intelligence_sources.length > 0 && (
            <div className="mt-4 space-y-2 border-t border-slate-800 pt-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">Threat Intelligence Provenance</div>
              {result.intelligence_sources.map((chk, idx) => (
                <div key={idx} className="flex items-center justify-between text-xs text-slate-300">
                  <span>{chk.provider}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                    {chk.check_status} · {chk.match_status.replace("_", " ")}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recommended Actions */}
        <div className="rounded-2xl border border-slate-800 bg-[#0B1120] p-6">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-300">
            <ShieldCheck className="h-4 w-4 text-cyan-400" /> Recommended Next Steps
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.recommended_actions.map((act, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                <span>{act}</span>
              </li>
            ))}
          </ul>
          <div className="mt-4 rounded-xl border border-slate-800 bg-[#060913] p-3 text-xs text-slate-400">
            India Cyber Crime Reporting:{" "}
            <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-cyan-400 hover:underline">
              cybercrime.gov.in <ExternalLink className="h-3 w-3" />
            </a>{" "}
            · Helpline <strong className="text-slate-200">1930</strong>
          </div>
        </div>
      </div>
    </div>
  );
}
