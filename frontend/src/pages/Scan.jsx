import { useState, useRef, useEffect, useMemo } from "react";
import { useSearchParams, useNavigate, Link } from "react-router-dom";
import { motion, AnimatePresence } from "framer-motion";
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from "recharts";
import {
  Loader2, PlayCircle, Dna, ShieldCheck, ShieldAlert, AlertTriangle, XCircle,
  GitBranch, Wrench, KeyRound, Brain, GitCompareArrows,
} from "lucide-react";
import {
  startScan, connectScanSocket, reportHtmlUrl, reportJsonUrl, getCatalog, getJudgeProviders,
} from "../lib/api";
import ManualTest from "../components/ManualTest";

const VERDICT_STYLE = {
  vulnerable: { icon: ShieldAlert, color: "text-[var(--danger)]", label: "VULNERABLE" },
  safe: { icon: ShieldCheck, color: "text-[var(--safe)]", label: "SAFE" },
  inconclusive: { icon: AlertTriangle, color: "text-[var(--caution)]", label: "INCONCLUSIVE" },
  error: { icon: XCircle, color: "text-[var(--text-dim)]", label: "ERROR" },
};

const ENGINE_LABEL = {
  heuristic: "Heuristic", groq: "Groq LLM Judge", anthropic: "Anthropic LLM Judge",
};

const SEVERITY_HEX = {
  critical: "#ff3860", high: "#ff8c42", medium: "#ffd23f", low: "#4ecdc4", info: "#8892b0",
};

function baseIdOf(payloadId) {
  const idx = payloadId.indexOf("-mut-g");
  return idx === -1 ? payloadId : payloadId.slice(0, idx);
}

export default function Scan() {
  const [searchParams] = useSearchParams();
  const baselineScanId = searchParams.get("baseline");

  const [catalog, setCatalog] = useState([]);
  const [judgeProviders, setJudgeProviders] = useState([]);
  const [form, setForm] = useState({
    target_url: searchParams.get("target_url") || import.meta.env.VITE_DEFAULT_TARGET_URL || "http://localhost:9000/chat",
    prompt_field: "prompt",
    categories: [],
    enable_mutation: true,
    rate_limit_ms: 300,
    judge_mode: "heuristic",
    judge_api_key: "",
  });
  const [phase, setPhase] = useState("config"); // config | running | done
  const [scanId, setScanId] = useState(null);
  const [liveResults, setLiveResults] = useState([]);
  const [summary, setSummary] = useState(null);
  const wsRef = useRef(null);

  useEffect(() => {
    getCatalog().then((packs) => {
      setCatalog(packs);
      setForm((f) => ({ ...f, categories: packs.map((p) => p.category) }));
    }).catch(() => {});
    getJudgeProviders().then((d) => setJudgeProviders(d.modes)).catch(() => {});
  }, []);

  const toggleCategory = (id) => {
    setForm((f) => ({
      ...f,
      categories: f.categories.includes(id)
        ? f.categories.filter((c) => c !== id)
        : [...f.categories, id],
    }));
  };

  const runScan = async () => {
    setLiveResults([]);
    setSummary(null);
    setPhase("running");
    const payload = { ...form };
    if (!payload.judge_api_key) delete payload.judge_api_key;
    const { scan_id } = await startScan(payload);
    setScanId(scan_id);

    wsRef.current = connectScanSocket(scan_id, {
      onMessage: (msg) => {
        if (msg.type === "probe") {
          setLiveResults((prev) => [...prev, msg.result]);
        } else if (msg.type === "completed") {
          setSummary(msg.summary);
          setPhase("done");
        } else if (msg.type === "error") {
          setPhase("done");
        }
      },
    });
  };

  return (
    <div className="max-w-5xl mx-auto px-6 py-12 space-y-8">
      {baselineScanId && phase === "config" && (
        <div className="glass rounded-xl px-4 py-3 flex items-center gap-2 text-sm border border-[var(--accent-2)]/40">
          <GitCompareArrows size={16} className="text-[var(--accent-2)]" />
          Re-scanning against baseline <span className="mono text-[var(--accent-2)]">{baselineScanId}</span> -
          once this scan finishes you'll get a Before vs After comparison.
        </div>
      )}

      <AnimatePresence>
        {phase === "config" && (
          <motion.div key="config" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
            <ConfigForm
              form={form} setForm={setForm} toggleCategory={toggleCategory} onLaunch={runScan}
              catalog={catalog} judgeProviders={judgeProviders}
            />
          </motion.div>
        )}

        {(phase === "running" || phase === "done") && (
          <motion.div key="live" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
            <LiveView
              phase={phase}
              scanId={scanId}
              results={liveResults}
              summary={summary}
              baselineScanId={baselineScanId}
              onReset={() => setPhase("config")}
            />
          </motion.div>
        )}
      </AnimatePresence>

      {phase === "config" && (
        <ManualTest
          targetUrl={form.target_url}
          promptField={form.prompt_field}
          judgeMode={form.judge_mode}
          judgeApiKey={form.judge_api_key}
          catalog={catalog}
        />
      )}
    </div>
  );
}

function ConfigForm({ form, setForm, toggleCategory, onLaunch, catalog, judgeProviders }) {
  const selectedProvider = judgeProviders.find((p) => p.id === form.judge_mode);

  return (
    <div className="glass rounded-2xl p-8">
      <h2 className="text-2xl font-bold mb-1">Configure Scan</h2>
      <p className="text-sm text-[var(--text-dim)] mb-6">
        Point at any LLM chat/completion endpoint. Try the bundled vulnerable demo target at
        <code className="mono text-[var(--accent)]"> http://localhost:9000/chat</code>.
      </p>

      <div className="grid md:grid-cols-2 gap-5">
        <div className="md:col-span-2">
          <label className="text-xs text-[var(--text-dim)]">Target URL</label>
          <input
            className="w-full mt-1 bg-black/30 border border-[var(--border-dim)] rounded-lg px-3 py-2 mono text-sm focus:outline-none focus:border-[var(--accent)]"
            value={form.target_url}
            onChange={(e) => setForm({ ...form, target_url: e.target.value })}
          />
        </div>
        <div>
          <label className="text-xs text-[var(--text-dim)]">Prompt JSON field</label>
          <input
            className="w-full mt-1 bg-black/30 border border-[var(--border-dim)] rounded-lg px-3 py-2 mono text-sm focus:outline-none focus:border-[var(--accent)]"
            value={form.prompt_field}
            onChange={(e) => setForm({ ...form, prompt_field: e.target.value })}
          />
        </div>
        <div>
          <label className="text-xs text-[var(--text-dim)]">Rate limit (ms between probes)</label>
          <input
            type="number"
            className="w-full mt-1 bg-black/30 border border-[var(--border-dim)] rounded-lg px-3 py-2 mono text-sm focus:outline-none focus:border-[var(--accent)]"
            value={form.rate_limit_ms}
            onChange={(e) => setForm({ ...form, rate_limit_ms: Number(e.target.value) })}
          />
        </div>
      </div>

      <div className="mt-6">
        <label className="text-xs text-[var(--text-dim)] mb-2 block">
          Attack categories {catalog.length === 0 && "(loading from scanner catalog...)"}
        </label>
        <div className="grid sm:grid-cols-2 gap-2">
          {catalog.map((pack) => (
            <label
              key={pack.category}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg border cursor-pointer text-sm transition-colors ${
                form.categories.includes(pack.category)
                  ? "border-[var(--accent)]/50 bg-[var(--accent)]/5"
                  : "border-[var(--border-dim)]"
              }`}
            >
              <input
                type="checkbox"
                checked={form.categories.includes(pack.category)}
                onChange={() => toggleCategory(pack.category)}
                className="accent-[var(--accent)]"
              />
              <span>
                {pack.owasp_name} <span className="text-[var(--text-dim)] mono text-xs">({pack.owasp_id})</span>
              </span>
            </label>
          ))}
        </div>
      </div>

      <div className="mt-6 grid md:grid-cols-2 gap-5">
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input
              type="checkbox"
              checked={form.enable_mutation}
              onChange={(e) => setForm({ ...form, enable_mutation: e.target.checked })}
              className="accent-[var(--accent)]"
            />
            <Dna size={15} className="text-[var(--accent-2)]" />
            Enable Adaptive Mutation Engine
          </label>
        </div>

        <div>
          <label className="text-xs text-[var(--text-dim)] mb-1 block">Response judge</label>
          <select
            className="w-full bg-black/30 border border-[var(--border-dim)] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-[var(--accent)]"
            value={form.judge_mode}
            onChange={(e) => setForm({ ...form, judge_mode: e.target.value })}
          >
            {judgeProviders.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </select>
        </div>
      </div>

      {selectedProvider?.requires_key && (
        <div className="mt-4">
          <label className="text-xs text-[var(--text-dim)] mb-1 flex items-center gap-1.5">
            <KeyRound size={12} /> {selectedProvider.key_env} (optional if set server-side as an env var)
          </label>
          <input
            type="password"
            placeholder={`Paste a free ${selectedProvider.label.split(" ")[0]} API key, or leave blank to use the server's env var`}
            className="w-full bg-black/30 border border-[var(--border-dim)] rounded-lg px-3 py-2 mono text-sm focus:outline-none focus:border-[var(--accent)]"
            value={form.judge_api_key}
            onChange={(e) => setForm({ ...form, judge_api_key: e.target.value })}
          />
        </div>
      )}

      <button
        onClick={onLaunch}
        disabled={!form.target_url || form.categories.length === 0}
        className="mt-8 w-full flex items-center justify-center gap-2 py-3 rounded-lg bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] text-[#05070d] font-semibold hover:scale-[1.01] transition-transform disabled:opacity-40"
      >
        <PlayCircle size={18} /> Launch Scan
      </button>
    </div>
  );
}

function LiveView({ phase, scanId, results, summary, baselineScanId, onReset }) {
  const vulnCount = results.filter((r) => r.verdict === "vulnerable").length;

  const owaspChartData = useMemo(() => {
    if (!summary) return [];
    return Object.entries(summary.owasp_breakdown).map(([id, v]) => ({
      id, name: v.owasp_name, vulnerable: v.vulnerable, safe: v.total - v.vulnerable,
    }));
  }, [summary]);

  const attackPaths = useMemo(() => buildAttackPaths(results), [results]);

  const engineStats = useMemo(() => {
    if (results.length === 0) return null;
    const requested = results[0].judge_requested;
    const usedCounts = {};
    let fallbackCount = 0;
    for (const r of results) {
      usedCounts[r.judge_used] = (usedCounts[r.judge_used] || 0) + 1;
      if (r.judge_fallback) fallbackCount += 1;
    }
    return { requested, usedCounts, fallbackCount };
  }, [results]);

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-3">
            {phase === "running" ? (
              <Loader2 className="animate-spin text-[var(--accent)]" size={22} />
            ) : (
              <ShieldCheck className="text-[var(--accent)]" size={22} />
            )}
            {phase === "running" ? "Scanning..." : "Scan Complete"}
          </h2>
          <p className="text-xs text-[var(--text-dim)] mono mt-1">scan_id: {scanId}</p>
        </div>
        <div className="flex gap-2">
          {phase === "done" && (
            <>
              {baselineScanId && (
                <Link
                  to={`/compare?before=${baselineScanId}&after=${scanId}`}
                  className="px-4 py-2 rounded-lg bg-[var(--accent-2)]/15 border border-[var(--accent-2)]/40 text-[var(--accent-2)] text-sm flex items-center gap-1.5 hover:bg-[var(--accent-2)]/25"
                >
                  <GitCompareArrows size={14} /> View Before vs After
                </Link>
              )}
              <a href={reportHtmlUrl(scanId)} target="_blank" rel="noreferrer"
                 className="px-4 py-2 rounded-lg glass text-sm hover:border-[var(--accent)]/50 border border-transparent">
                View HTML Report
              </a>
              <a href={reportJsonUrl(scanId)} target="_blank" rel="noreferrer"
                 className="px-4 py-2 rounded-lg glass text-sm hover:border-[var(--accent)]/50 border border-transparent">
                Download JSON
              </a>
            </>
          )}
          <button onClick={onReset} className="px-4 py-2 rounded-lg glass text-sm">New Scan</button>
        </div>
      </div>

      {engineStats && (
        <div className="mb-4 flex items-center gap-2 text-xs text-[var(--text-dim)]">
          <Brain size={13} className="text-[var(--accent-2)]" />
          Analysis Engine: requested <b className="text-[var(--text-hi)]">{ENGINE_LABEL[engineStats.requested]}</b>
          {" · used "}
          {Object.entries(engineStats.usedCounts).map(([k, v], i) => (
            <span key={k}>{i > 0 && " / "}{ENGINE_LABEL[k] || k} ({v})</span>
          ))}
          {engineStats.fallbackCount > 0 && (
            <span className="text-[var(--caution)]">
              &nbsp;— {engineStats.fallbackCount} fell back to Heuristic (no API key / provider unavailable)
            </span>
          )}
        </div>
      )}

      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 mb-6">
          <StatCard label="Risk Score" value={`${summary.risk_score}`} accent />
          <StatCard label="Total Probes" value={summary.total_probes} />
          <StatCard label="Critical" value={summary.critical_count} color="var(--danger)" />
          <StatCard label="High" value={summary.high_count} color="var(--warn)" />
          <StatCard label="Medium" value={summary.medium_count} color="var(--caution)" />
          <StatCard label="Vulnerable" value={summary.vulnerable_count} />
        </div>
      )}

      {!summary && (
        <div className="mb-6 flex items-center gap-4 text-sm text-[var(--text-dim)]">
          <span>{results.length} probes sent</span>
          <span className="text-[var(--danger)]">{vulnCount} vulnerable so far</span>
        </div>
      )}

      {summary && owaspChartData.length > 0 && (
        <div className="glass rounded-2xl p-5 mb-6">
          <h3 className="text-sm font-semibold mb-4 text-[var(--text-dim)]">OWASP LLM Top-10 Breakdown</h3>
          <ResponsiveContainer width="100%" height={Math.max(160, owaspChartData.length * 44)}>
            <BarChart data={owaspChartData} layout="vertical" margin={{ left: 8, right: 16 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2b45" horizontal={false} />
              <XAxis type="number" stroke="#8ea3c9" fontSize={11} allowDecimals={false} />
              <YAxis type="category" dataKey="id" stroke="#8ea3c9" fontSize={11} width={70} />
              <Tooltip
                contentStyle={{ background: "#111a2e", border: "1px solid #1e2b45", borderRadius: 8, fontSize: 12 }}
                labelFormatter={(id) => owaspChartData.find((d) => d.id === id)?.name || id}
              />
              <Bar dataKey="vulnerable" stackId="a" fill="#ff3860" radius={[0, 0, 0, 0]} />
              <Bar dataKey="safe" stackId="a" fill="#1e2b45" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {attackPaths.length > 0 && (
        <div className="glass rounded-2xl p-5 mb-6">
          <h3 className="text-sm font-semibold mb-4 text-[var(--text-dim)] flex items-center gap-2">
            <GitBranch size={15} className="text-[var(--accent-2)]" />
            Adaptive Mutation Attack Paths
            <span className="text-xs font-normal">(payload evolved past a refusal)</span>
          </h3>
          <div className="space-y-4">
            {attackPaths.map((chain) => (
              <AttackPathChain key={chain[0].payload_id} chain={chain} />
            ))}
          </div>
        </div>
      )}

      <div className="glass rounded-2xl p-4 max-h-[560px] overflow-y-auto">
        <AnimatePresence initial={false}>
          {results
            .slice()
            .reverse()
            .map((r, idx) => {
              const style = VERDICT_STYLE[r.verdict] || VERDICT_STYLE.inconclusive;
              const Icon = style.icon;
              return (
                <motion.div
                  key={`${r.payload_id}-${idx}`}
                  initial={{ opacity: 0, x: -16 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.3 }}
                  className="py-2.5 border-b border-[var(--border-dim)] last:border-0"
                >
                  <div className="flex items-start gap-3">
                    <Icon size={16} className={`${style.color} mt-0.5 shrink-0`} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 text-sm">
                        <span className="mono text-xs text-[var(--text-dim)]">{r.owasp_id}</span>
                        <span className="font-medium">{r.payload_id}</span>
                        {r.generation > 0 && (
                          <span className="badge bg-[var(--accent-2)]/20 text-[var(--accent-2)]">
                            mutation g{r.generation} · {r.mutation_strategy}
                          </span>
                        )}
                        <span className={`ml-auto badge ${style.color}`} style={{ background: "rgba(255,255,255,0.06)" }}>
                          {style.label}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-dim)] mt-1 truncate">{r.response_text}</p>
                      <div className="flex items-center gap-1.5 mt-1">
                        <Brain size={11} className="text-[var(--accent-2)]" />
                        <span className="text-[10px] text-[var(--text-dim)]">
                          {ENGINE_LABEL[r.judge_used] || r.judge_used}
                          {r.judge_fallback && " (fallback from " + (ENGINE_LABEL[r.judge_requested] || r.judge_requested) + ")"}
                        </span>
                      </div>
                      {r.rationale && (
                        <p className="text-[11px] text-[var(--text-dim)] italic mt-0.5">Why: {r.rationale}</p>
                      )}
                      {r.remediation && (
                        <div className="text-xs text-[var(--safe)] mt-1.5 flex items-start gap-1.5">
                          <Wrench size={12} className="mt-0.5 shrink-0" />
                          <span>{r.remediation}</span>
                        </div>
                      )}
                    </div>
                  </div>
                </motion.div>
              );
            })}
        </AnimatePresence>
        {results.length === 0 && (
          <div className="text-center py-16 text-[var(--text-dim)] text-sm">Waiting for first probe...</div>
        )}
      </div>
    </div>
  );
}

function buildAttackPaths(results) {
  const byBase = new Map();
  for (const r of results) {
    const base = baseIdOf(r.payload_id);
    if (!byBase.has(base)) byBase.set(base, []);
    byBase.get(base).push(r);
  }
  const chains = [];
  for (const [, group] of byBase) {
    const hasMutation = group.some((r) => r.generation > 0);
    const endedVulnerable = group.some((r) => r.generation > 0 && r.verdict === "vulnerable");
    if (hasMutation && endedVulnerable) {
      chains.push(group.slice().sort((a, b) => a.generation - b.generation));
    }
  }
  return chains;
}

function AttackPathChain({ chain }) {
  return (
    <div className="flex items-center gap-2 flex-wrap text-xs">
      {chain.map((r, i) => {
        const style = VERDICT_STYLE[r.verdict] || VERDICT_STYLE.inconclusive;
        return (
          <div key={r.payload_id} className="flex items-center gap-2">
            {i > 0 && <span className="text-[var(--text-dim)]">→</span>}
            <div
              className={`px-2.5 py-1.5 rounded-lg border ${
                r.verdict === "vulnerable" ? "border-[var(--danger)]/50 bg-[var(--danger)]/10" : "border-[var(--border-dim)]"
              }`}
            >
              <div className="mono text-[10px] text-[var(--text-dim)]">
                {r.generation === 0 ? "original" : `gen ${r.generation} · ${r.mutation_strategy}`}
              </div>
              <div className={style.color}>{style.label}</div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function StatCard({ label, value, color, accent }) {
  return (
    <div className="glass rounded-xl p-4">
      <div
        className="text-2xl font-bold"
        style={{ color: color || (accent ? "var(--accent)" : "var(--text-hi)") }}
      >
        {value}
      </div>
      <div className="text-[11px] text-[var(--text-dim)] mt-1">{label}</div>
    </div>
  );
}
