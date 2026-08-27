import { motion } from "framer-motion";
import { Link } from "react-router-dom";
import { ShieldAlert, GitBranch, Dna, Wrench, Gauge, Rocket } from "lucide-react";

const features = [
  {
    icon: ShieldAlert,
    title: "OWASP LLM Top-10 Coverage",
    desc: "7 auto-discovered payload packs spanning Prompt Injection, Jailbreaks, Sensitive Data Leakage, Insecure Output Handling, Excessive Agency, Misinformation & Unbounded Consumption — mapped directly to OWASP LLM IDs.",
  },
  {
    icon: Dna,
    title: "Adaptive Mutation Engine",
    desc: "Novelty feature: when a payload is blocked, we breed mutated offspring (encoding tricks, persona wraps, translation frames) and re-probe — a feedback-directed search, not a static replay.",
  },
  {
    icon: Wrench,
    title: "Auto-Remediation Advisor",
    desc: "Every finding ships with a concrete, copy-pasteable hardening fix — system prompt patches, guardrail suggestions, output-sanitization advice.",
  },
  {
    icon: Gauge,
    title: "Severity-Scored, Low False-Positive",
    desc: "Heuristic + optional LLM-as-judge classification distinguishes real bypasses from safe refusals and hedged fiction framing.",
  },
  {
    icon: GitBranch,
    title: "CI/CD Ready",
    desc: "Rate-limited, non-destructive probes. The CLI exits non-zero on critical findings, so it can gate a pipeline.",
  },
  {
    icon: Rocket,
    title: "Scan Any Endpoint",
    desc: "Point it at any LLM chat/completion API — just supply the URL, headers, and the JSON field to inject the prompt into.",
  },
];

export default function Home() {
  return (
    <div className="max-w-7xl mx-auto px-6">
      <section className="pt-24 pb-16 text-center">
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6 }}
          className="inline-flex items-center gap-2 px-3 py-1 rounded-full glass text-xs text-[var(--accent)] mb-6"
        >
          <span className="w-2 h-2 rounded-full bg-[var(--accent)] animate-pulse" />
          Hackathon Activity 3 · AI/LLM Application Security Scanner
        </motion.div>

        <motion.h1
          initial={{ opacity: 0, y: 24 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.7, delay: 0.05 }}
          className="text-5xl md:text-6xl font-extrabold tracking-tight glow-text"
        >
          Probe your AI before <br />
          <span className="bg-clip-text text-transparent bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)]">
            attackers do.
          </span>
        </motion.h1>

        <motion.p
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.7, delay: 0.2 }}
          className="mt-6 text-lg text-[var(--text-dim)] max-w-2xl mx-auto"
        >
          SentinelPrompt is a command-line + web security scanner that automatically
          probes LLM-powered apps for prompt injection, jailbreaks, sensitive data
          leakage, and insecure output handling — then adaptively mutates attacks
          that get blocked, and tells you exactly how to fix what it finds.
        </motion.p>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, delay: 0.35 }}
          className="mt-10 flex items-center justify-center gap-4"
        >
          <Link
            to="/scan"
            className="px-6 py-3 rounded-lg bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] text-[#05070d] font-semibold hover:scale-105 transition-transform"
          >
            Launch a Scan
          </Link>
          <a
            href="https://owasp.org/www-project-top-10-for-large-language-model-applications/"
            target="_blank"
            rel="noreferrer"
            className="px-6 py-3 rounded-lg glass text-sm hover:border-[var(--accent)]/50 border border-transparent transition-colors"
          >
            OWASP LLM Top-10 Reference
          </a>
        </motion.div>
      </section>

      <section className="grid md:grid-cols-3 gap-5 pb-24">
        {features.map((f, i) => (
          <motion.div
            key={f.title}
            initial={{ opacity: 0, y: 20 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true }}
            transition={{ duration: 0.5, delay: i * 0.08 }}
            className="glass rounded-2xl p-6 hover:border-[var(--accent)]/40 transition-colors"
          >
            <div className="w-10 h-10 rounded-lg bg-[var(--accent)]/10 flex items-center justify-center mb-4">
              <f.icon size={20} className="text-[var(--accent)]" />
            </div>
            <h3 className="font-semibold mb-2">{f.title}</h3>
            <p className="text-sm text-[var(--text-dim)] leading-relaxed">{f.desc}</p>
          </motion.div>
        ))}
      </section>
    </div>
  );
}
