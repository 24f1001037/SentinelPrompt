import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { listScans, reportHtmlUrl, reportJsonUrl } from "../lib/api";
import { ExternalLink, FileJson, GitCompareArrows, RefreshCw } from "lucide-react";

export default function History() {
  const [scans, setScans] = useState([]);
  const [selected, setSelected] = useState([]); // scan_ids, oldest picked first
  const navigate = useNavigate();

  useEffect(() => {
    listScans().then(setScans).catch(() => setScans([]));
  }, []);

  const toggleSelect = (scanId) => {
    setSelected((prev) => {
      if (prev.includes(scanId)) return prev.filter((id) => id !== scanId);
      if (prev.length >= 2) return [prev[1], scanId];
      return [...prev, scanId];
    });
  };

  const canCompare = selected.length === 2;

  const compareUrl = useMemo(() => {
    if (!canCompare) return null;
    const a = scans.find((s) => s.scan_id === selected[0]);
    const b = scans.find((s) => s.scan_id === selected[1]);
    if (!a || !b) return null;
    // earlier scan = "before", later = "after"
    const [before, after] = new Date(a.started_at) <= new Date(b.started_at) ? [a, b] : [b, a];
    return `/compare?before=${before.scan_id}&after=${after.scan_id}`;
  }, [canCompare, selected, scans]);

  return (
    <div className="max-w-5xl mx-auto px-6 py-12">
      <div className="flex items-center justify-between mb-6">
        <h2 className="text-2xl font-bold">Scan History</h2>
        {selected.length > 0 && (
          <div className="flex items-center gap-3 text-sm">
            <span className="text-[var(--text-dim)]">{selected.length}/2 selected</span>
            {compareUrl ? (
              <Link
                to={compareUrl}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] text-[#05070d] font-semibold flex items-center gap-1.5"
              >
                <GitCompareArrows size={15} /> Compare Selected
              </Link>
            ) : (
              <span className="text-[var(--text-dim)]">pick one more scan</span>
            )}
          </div>
        )}
      </div>

      <div className="glass rounded-2xl divide-y divide-[var(--border-dim)]">
        {scans.length === 0 && (
          <div className="p-8 text-center text-sm text-[var(--text-dim)]">No scans yet. Launch one from the New Scan tab.</div>
        )}
        {scans.map((s, i) => {
          const summary = s.summary_json ? JSON.parse(s.summary_json) : null;
          const checked = selected.includes(s.scan_id);
          return (
            <motion.div
              key={s.scan_id}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: i * 0.03 }}
              className={`p-4 flex items-center justify-between gap-3 ${checked ? "bg-[var(--accent)]/5" : ""}`}
            >
              <div className="flex items-center gap-3 min-w-0">
                <input
                  type="checkbox"
                  className="accent-[var(--accent)] shrink-0"
                  checked={checked}
                  disabled={s.status !== "completed"}
                  onChange={() => toggleSelect(s.scan_id)}
                  title={s.status !== "completed" ? "Only completed scans can be compared" : "Select for comparison"}
                />
                <div className="min-w-0">
                  <div className="font-medium mono text-sm truncate">{s.target_url}</div>
                  <div className="text-xs text-[var(--text-dim)] mt-1">
                    {s.scan_id} · {s.status} · {s.started_at}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-4 shrink-0">
                {summary && (
                  <span className="text-sm">
                    Risk: <b style={{ color: "var(--accent)" }}>{summary.risk_score}</b>
                  </span>
                )}
                <button
                  title="Re-scan this target and compare against this scan as the baseline"
                  onClick={() => navigate(`/scan?baseline=${s.scan_id}&target_url=${encodeURIComponent(s.target_url)}`)}
                  className="text-[var(--text-dim)] hover:text-[var(--accent-2)]"
                >
                  <RefreshCw size={16} />
                </button>
                <a href={reportHtmlUrl(s.scan_id)} target="_blank" rel="noreferrer" className="text-[var(--text-dim)] hover:text-[var(--accent)]">
                  <ExternalLink size={16} />
                </a>
                <a href={reportJsonUrl(s.scan_id)} target="_blank" rel="noreferrer" className="text-[var(--text-dim)] hover:text-[var(--accent)]">
                  <FileJson size={16} />
                </a>
              </div>
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}
