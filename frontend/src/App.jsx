import { Routes, Route } from "react-router-dom";
import CyberBackground from "./components/CyberBackground";
import Navbar from "./components/Navbar";
import Home from "./pages/Home";
import Scan from "./pages/Scan";
import History from "./pages/History";
import Compare from "./pages/Compare";

export default function App() {
  return (
    <div className="min-h-screen">
      <CyberBackground />
      <Navbar />
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/scan" element={<Scan />} />
        <Route path="/history" element={<History />} />
        <Route path="/compare" element={<Compare />} />
      </Routes>
      <footer className="text-center text-xs text-[var(--text-dim)] py-10">
        SentinelPrompt · Built for Cognizant Hackathon Activity 3 · AI/LLM Application Security Scanner
      </footer>
    </div>
  );
}
