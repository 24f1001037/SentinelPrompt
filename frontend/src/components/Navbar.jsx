import { Link, useLocation } from "react-router-dom";
import { motion } from "framer-motion";
import { ShieldHalf, Radar, History, Home } from "lucide-react";

const links = [
  { to: "/", label: "Home", icon: Home },
  { to: "/scan", label: "New Scan", icon: Radar },
  { to: "/history", label: "History", icon: History },
];

export default function Navbar() {
  const { pathname } = useLocation();
  return (
    <div className="sticky top-0 z-50 glass border-b border-[var(--border-dim)]">
      <div className="max-w-7xl mx-auto px-6 py-3 flex items-center justify-between">
        <Link to="/" className="flex items-center gap-2 group">
          <motion.div
            whileHover={{ rotate: 12 }}
            className="w-9 h-9 rounded-lg bg-gradient-to-br from-[var(--accent)] to-[var(--accent-2)] flex items-center justify-center"
          >
            <ShieldHalf size={20} className="text-[#05070d]" />
          </motion.div>
          <div>
            <div className="font-bold tracking-tight leading-none">SentinelPrompt</div>
            <div className="text-[10px] text-[var(--text-dim)] leading-none mt-0.5">AI/LLM Security Scanner</div>
          </div>
        </Link>
        <div className="flex items-center gap-1">
          {links.map(({ to, label, icon: Icon }) => {
            const active = pathname === to;
            return (
              <Link
                key={to}
                to={to}
                className={`relative px-4 py-2 rounded-lg text-sm flex items-center gap-1.5 transition-colors ${
                  active ? "text-[var(--accent)]" : "text-[var(--text-dim)] hover:text-white"
                }`}
              >
                <Icon size={15} />
                {label}
                {active && (
                  <motion.div
                    layoutId="nav-pill"
                    className="absolute inset-0 -z-10 rounded-lg bg-[var(--accent)]/10 border border-[var(--accent)]/30"
                  />
                )}
              </Link>
            );
          })}
        </div>
      </div>
    </div>
  );
}
