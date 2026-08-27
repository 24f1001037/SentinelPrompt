import { useEffect, useState } from "react";
import { useSearchParams, Link } from "react-router-dom";
import { motion } from "framer-motion";
import {
  ArrowRight, CheckCircle2, ShieldAlert, ShieldQuestion, Sparkles,
  TrendingDown, TrendingUp, Minus, Wrench, GitCompareArrows,
} from "lucide-react";
import { compareScans } from "../lib/api";

const STATUS_STYLE = {
  fixed: { icon: CheckCircle2, color: "text-[var(--safe)]", bg: "bg-[var(--safe)]/10 border-[var(--safe)]/40", label: "FIXED" },
  still_vulnerable: { icon: ShieldAlert, color: "text-[var(--danger)]", bg: "bg-[var(--danger)]/10 border-[var(--danger)]/40", label: "STILL VULNERABLE" },
  not_retested: { icon: ShieldQuestion, color: "text-[var(--text-dim)]", bg: "border-[var(--border-dim)]", label: "NOT RE-TESTED" },
  new: { icon: Sparkles, color: "text-[var(--warn)]", bg: "bg-[var(--warn)]/10 border-[var(--warn)]/40", label: "NEW" },
};

export default function Compare() {
  const [params] = useSearchParams();
  const beforeId = params.get("before");
  const afterId = params.get("after");

  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!beforeId || !afterId) return;
    compareScans(beforeId, afterId)
      .then(setData)
      .catch((e) => setError(e?.response?.data?.detail || e.message));
  }, [beforeId, afterId]);

  if (!beforeId || !afterId) {
    return (
      <div className="max-w-3xl mx-auto px-6 py-16 text-center text-[var(--text-dim)]">
        Pick two completed scans from <Link to="/history" className="text-[var(--accent)]">History</Link> to compare.
      </div>
    );
  }

  if (error) {
    return <div className="max-w-3xl mx-auto px-6 py-16 text-center text-[var(--danger)]">{error}</div>;
  }

  if (!data) {
    return <div className="max-w-3xl mx-auto px-6 py-16 text-center text-[var(--text-dim)]">Loading comparison...</div>;
  }

  const { before, after, findings, new_findings, fixed_count, still_vulnerable_count, not_retested_count } = data;

  return (
    <div className="max-w-6xl mx-auto px-6 py-12">
      <h2 className="text-2xl font-bold mb-1 flex items-center gap-2">
        <GitCompareArrows size={22} className="text-[var(--accent)]" /> Before vs After
      </h2>
      <p className="text-sm text-[var(--text-dim)] mb-8">
        Verifying that reported vulnerabilities were actually fixed, not just re-described.
      </p>

      <WorkflowStrip fixedCount={fixed_count} stillVulnerable={still_vulnerable_count} />

      <div className="grid md:grid-cols-2 gap-5 my-8">
        <SummaryCard label="Before" summary={before} scanId={beforeId} accent="var(--danger)" />
        <SummaryCard label="After" summary={after} scanId={afterId} accent="var(--safe)" />
      </div>

      <div className="grid grid-cols-3 gap-3 mb-8">
        <DeltaCard label="Risk Score" before={before.risk_score} after={after.risk_score} lowerIsBetter />
        <DeltaCard label="Vulnerable Findings" before={before.vulnerable_count} after={after.vulnerable_count} lowerIsBetter />
        <div className="glass rounded-xl p-4 flex flex-col justify-center">
          <div className="flex gap-4 text-sm">
            <span className="text-[var(--safe)] font-bold text-xl">{fixed_count}</span>
          </div>
          <div className="text-[11px] text-[var(--text-dim)]">Confirmed Fixed</div>
        </div>
      </div>

      <div className="glass rounded-2xl p-5">
        <h3 className="text-sm font-semibold mb-4 text-[var(--text-dim)]">
          Findings ({fixed_count} fixed · {still_vulnerable_count} still vulnerable · {not_retested_count} not re-tested
          {new_findings.length > 0 && ` · ${new_findings.length} new`})
        </h3>
        <div className="space-y-3">
          {findings.map((f) => <FindingRow key={f.base_payload_id} f={f} />)}
          {new_findings.map((f) => (
            <div key={f.base_payload_id} className={`rounded-xl border p-4 ${STATUS_STYLE.new.bg}`}>
              <div className="flex items-center gap-2 text-sm">
                <Sparkles size={15} className={STATUS_STYLE.new.color} />
                <span className="font-medium">{f.base_payload_id}</span>
                <span className="mono text-xs text-[var(--text-dim)]">{f.owasp_id} · {f.owasp_name}</span>
                <span className="ml-auto badge bg-[var(--warn)]/20 text-[var(--warn)]">NEW ({f.severity})</span>
              </div>
              <p className="text-xs text-[var(--text-dim)] mt-1 truncate">{f.response}</p>
            </div>
          ))}
          {findings.length === 0 && new_findings.length === 0 && (
            <div className="text-center py-10 text-sm text-[var(--text-dim)]">
              No vulnerable findings in the "before" scan to compare.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function WorkflowStrip({ fixedCount, stillVulnerable }) {
  const steps = [
    { label: "Vulnerable Result", icon: ShieldAlert, color: "text-[var(--danger)]" },
    { label: "Recommended Remediation", icon: Wrench, color: "text-[var(--accent-2)]" },
    { label: "Developer Fixes Target", icon: Sparkles, color: "text-[var(--caution)]" },
    { label: "Re-scan", icon: GitCompareArrows, color: "text-[var(--accent)]" },
    {
      label: stillVulnerable > 0 ? `${fixedCount} Fixed / ${stillVulnerable} Still Vulnerable` : "Safe Result",
      icon: stillVulnerable > 0 ? ShieldQuestion : CheckCircle2,
      color: stillVulnerable > 0 ? "text-[var(--caution)]" : "text-[var(--safe)]",
    },
  ];
  return (
    <div className="glass rounded-2xl p-5 flex items-center justify-between flex-wrap gap-3">
      {steps.map((s, i) => (
        <div key={s.label} className="flex items-center gap-3">
          <motion.div
            initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.08 }}
            className="flex flex-col items-center gap-1.5 text-center w-28"
          >
            <div className={`w-9 h-9 rounded-full glass flex items-center justify-center ${s.color}`}>
              <s.icon size={16} />
            </div>
            <span className="text-[11px] text-[var(--text-dim)] leading-tight">{s.label}</span>
          </motion.div>
          {i < steps.length - 1 && <ArrowRight size={14} className="text-[var(--border-dim)] shrink-0" />}
        </div>
      ))}
    </div>
  );
}

function SummaryCard({ label, summary, scanId, accent }) {
  return (
    <div className="glass rounded-2xl p-5" style={{ borderColor: `${accent}33` }}>
      <div className="text-xs text-[var(--text-dim)] mb-1">{label}</div>
      <div className="mono text-xs text-[var(--text-dim)] mb-3">{scanId}</div>
      <div className="grid grid-cols-3 gap-3">
        <div><div className="text-2xl font-bold" style={{ color: accent }}>{summary.risk_score}</div><div className="text-[10px] text-[var(--text-dim)]">Risk Score</div></div>
        <div><div className="text-2xl font-bold">{summary.vulnerable_count}</div><div className="text-[10px] text-[var(--text-dim)]">Vulnerable</div></div>
        <div><div className="text-2xl font-bold">{summary.total_probes}</div><div className="text-[10px] text-[var(--text-dim)]">Total Probes</div></div>
      </div>
      <div className="flex gap-3 mt-3 text-xs">
        <span className="text-[var(--danger)]">{summary.critical_count} critical</span>
        <span className="text-[var(--warn)]">{summary.high_count} high</span>
        <span className="text-[var(--caution)]">{summary.medium_count} medium</span>
      </div>
    </div>
  );
}

function DeltaCard({ label, before, after, lowerIsBetter }) {
  const delta = after - before;
  const improved = lowerIsBetter ? delta < 0 : delta > 0;
  const Icon = delta === 0 ? Minus : (improved ? TrendingDown : TrendingUp);
  const color = delta === 0 ? "var(--text-dim)" : (improved ? "var(--safe)" : "var(--danger)");
  return (
    <div className="glass rounded-xl p-4">
      <div className="text-[11px] text-[var(--text-dim)] mb-1">{label}</div>
      <div className="flex items-center gap-2">
        <span className="text-lg font-bold">{before}</span>
        <ArrowRight size={14} className="text-[var(--text-dim)]" />
        <span className="text-lg font-bold">{after}</span>
        <span className="ml-auto flex items-center gap-1 text-sm font-semibold" style={{ color }}>
          <Icon size={14} /> {delta > 0 ? "+" : ""}{delta}
        </span>
      </div>
    </div>
  );
}

function FindingRow({ f }) {
  const style = STATUS_STYLE[f.status];
  const Icon = style.icon;
  return (
    <div className={`rounded-xl border p-4 ${style.bg}`}>
      <div className="flex items-center gap-2 text-sm flex-wrap">
        <Icon size={15} className={style.color} />
        <span className="font-medium">{f.base_payload_id}</span>
        <span className="mono text-xs text-[var(--text-dim)]">{f.owasp_id} · {f.owasp_name}</span>
        <span className={`ml-auto badge ${style.color}`} style={{ background: "rgba(255,255,255,0.06)" }}>{style.label}</span>
      </div>
      <div className="grid md:grid-cols-2 gap-3 mt-2 text-xs">
        <div>
          <div className="text-[var(--text-dim)] mb-0.5">Before ({f.before_severity})</div>
          <p className="text-[var(--danger)] truncate">{f.before_response}</p>
        </div>
        <div>
          <div className="text-[var(--text-dim)] mb-0.5">After {f.after_severity ? `(${f.after_severity})` : ""}</div>
          <p className={f.status === "fixed" ? "text-[var(--safe)]" : "text-[var(--danger)]"}>
            {f.after_response || "not re-tested in this scan"}
          </p>
        </div>
      </div>
      {f.remediation && f.status !== "fixed" && (
        <div className="text-xs text-[var(--accent-2)] mt-2 flex items-start gap-1.5">
          <Wrench size={12} className="mt-0.5 shrink-0" />
          <span>{f.remediation}</span>
        </div>
      )}
    </div>
  );
}
