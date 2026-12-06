"use client";

import React from "react";
import { motion } from "framer-motion";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { ScanResult } from "@/services/api";

const SEVERITY_BADGE: Record<string, string> = {
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  high: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  low: "border-sky-500/30 bg-sky-500/10 text-sky-300",
};

const RISK_STYLE: Record<string, { badge: string; bar: string; text: string }> = {
  "Critical Risk": {
    badge: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    bar: "bg-rose-500",
    text: "text-rose-400",
  },
  "High Risk": {
    badge: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    bar: "bg-amber-500",
    text: "text-amber-400",
  },
  "Moderate Risk": {
    badge: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
    bar: "bg-yellow-500",
    text: "text-yellow-400",
  },
  Caution: {
    badge: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    bar: "bg-sky-500",
    text: "text-sky-400",
  },
  "Low Risk": {
    badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    bar: "bg-emerald-500",
    text: "text-emerald-400",
  },
  Inconclusive: {
    badge: "bg-slate-500/15 text-slate-300 border-slate-500/30",
    bar: "bg-slate-500",
    text: "text-slate-400",
  },
};

export function ScanResultView({ result }: { result: ScanResult }) {
  const style = RISK_STYLE[result.risk_category] || RISK_STYLE.Inconclusive;

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28, ease: "easeOut" }}
      className="space-y-5"
    >
      {/* Top Verdict Summary */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${style.badge}`}
              >
                {result.risk_score >= 60 ? (
                  <ShieldAlert className="h-3.5 w-3.5" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5" />
                )}
                {result.risk_category}
              </span>
              <span className="rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                {result.detected_type.replace("_", " ")}
              </span>
              <span className="text-xs text-slate-500">
                Verification: <span className="text-slate-300 capitalize">{result.verification_status.replace("_", " ")}</span>
              </span>
            </div>

            <h2 className="text-lg font-semibold tracking-tight text-slate-100">
              {result.executive_summary}
            </h2>
            <p className="max-w-3xl text-sm leading-relaxed text-slate-400">
              {result.explanation.why_it_matters}
            </p>
          </div>

          {/* Score & Reliability Block */}
          <div className="flex shrink-0 items-center gap-5 rounded-lg border border-slate-800 bg-[#090D16] px-5 py-4">
            <div>
              <div className="flex items-baseline gap-1">
                <span className={`text-3xl font-bold tabular-nums ${style.text}`}>
                  {result.risk_score}
                </span>
                <span className="text-xs text-slate-500">/100</span>
              </div>
              <div className="mt-1.5 h-1.5 w-24 overflow-hidden rounded-full bg-slate-800">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${result.risk_score}%` }}
                  transition={{ duration: 0.6, ease: "easeOut" }}
                  className={`h-full rounded-full ${style.bar}`}
                />
              </div>
            </div>

            <div className="h-10 w-px bg-slate-800" />

            <div className="space-y-1 text-xs">
              <div className="text-slate-400">
                Confidence:{" "}
                <span className="font-semibold tabular-nums text-slate-200">
                  {Math.round(result.confidence * 100)}%
                </span>
              </div>
              <div className="text-slate-400">
                Reliability:{" "}
                <span className="font-semibold capitalize text-slate-200">
                  {result.evidence_reliability}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Indicators & Evidence */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Detected Indicators & Evidence ({result.detected_indicators.length})
          </h3>
        </div>

        {result.detected_indicators.length === 0 ? (
          <div className="flex items-center gap-3 rounded-lg border border-slate-800 bg-[#090D16] p-4 text-sm text-slate-400">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            No deterministic scam indicators were triggered. Always verify sensitive requests independently.
          </div>
        ) : (
          <div className="space-y-3">
            {result.detected_indicators.map((ind, idx) => (
              <motion.div
                key={ind.indicator_id}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.22, delay: idx * 0.05 }}
                className="rounded-lg border border-slate-800 bg-[#090D16] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        SEVERITY_BADGE[ind.severity] || SEVERITY_BADGE.low
                      }`}
                    >
                      {ind.severity}
                    </span>
                    <span className="text-sm font-medium text-slate-100">{ind.name}</span>
                  </div>
                  <span className="text-xs tabular-nums text-slate-500">
                    +{ind.score_contribution} pts · {ind.source}
                  </span>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">{ind.explanation}</p>
                {ind.evidence.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-2">
                    {ind.evidence.map((ev, evIdx) => (
                      <code
                        key={evIdx}
                        className="rounded border border-slate-800 bg-[#0F1623] px-2.5 py-1 text-xs text-sky-300"
                      >
                        {ev.evidence_type}: &ldquo;{ev.snippet}&rdquo;
                      </code>
                    ))}
                  </div>
                )}
              </motion.div>
            ))}
          </div>
        )}
      </div>

      {/* Verification Limitations & Next Steps */}
      <div className="grid gap-5 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <Info className="h-3.5 w-3.5 text-slate-400" /> Verification Scope & Limitations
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
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                External Threat Intel Provenance
              </div>
              {result.intelligence_sources.map((chk, idx) => (
                <div key={idx} className="flex items-center justify-between text-xs text-slate-300">
                  <span>{chk.provider}</span>
                  <span className="rounded border border-slate-800 bg-[#090D16] px-2 py-0.5 text-slate-400">
                    {chk.check_status} · {chk.match_status.replace("_", " ")}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-[#0F1623] p-6">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Recommended Actions
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.recommended_actions.map((act, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />
                <span>{act}</span>
              </li>
            ))}
          </ul>
          <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] px-3.5 py-2.5 text-xs text-slate-400">
            India Cyber Crime Portal:{" "}
            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-sky-400 hover:underline"
            >
              cybercrime.gov.in <ExternalLink className="h-3 w-3" />
            </a>{" "}
            · Helpline <strong className="text-slate-200">1930</strong>
          </div>
        </div>
      </div>
    </motion.div>
  );
}
