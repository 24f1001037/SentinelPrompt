import { useEffect, useRef } from "react";

export default function CyberBackground() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas.getContext("2d");
    let width, height, particles, raf;

    const CHARS = "01アイウエオｶｷｸｹｺカキクケコ$#{}<>/*&%".split("");

    function resize() {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
      const cols = Math.floor(width / 22);
      particles = new Array(cols).fill(0).map(() => Math.random() * -height);
    }

    function draw() {
      ctx.fillStyle = "rgba(5, 7, 13, 0.12)";
      ctx.fillRect(0, 0, width, height);
      ctx.font = "16px monospace";

      particles.forEach((y, i) => {
        const x = i * 22;
        const char = CHARS[Math.floor(Math.random() * CHARS.length)];
        const grad = ctx.createLinearGradient(0, y - 40, 0, y);
        grad.addColorStop(0, "rgba(100,255,218,0)");
        grad.addColorStop(1, "rgba(100,255,218,0.55)");
        ctx.fillStyle = grad;
        ctx.fillText(char, x, y);

        if (y > height && Math.random() > 0.975) {
          particles[i] = 0;
        } else {
          particles[i] = y + 18;
        }
      });
      raf = requestAnimationFrame(draw);
    }

    resize();
    window.addEventListener("resize", resize);
    raf = requestAnimationFrame(draw);
    return () => {
      window.removeEventListener("resize", resize);
      cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <div className="fixed inset-0 -z-10 overflow-hidden">
      <canvas ref={canvasRef} className="absolute inset-0 opacity-[0.35]" />
      <div className="absolute inset-0 grid-bg" />
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 80% 50% at 50% -10%, rgba(124,140,255,0.18), transparent), radial-gradient(ellipse 60% 40% at 90% 90%, rgba(100,255,218,0.10), transparent)",
        }}
      />
      <div className="absolute inset-0" style={{ background: "radial-gradient(circle at center, transparent 40%, #05070d 100%)" }} />
    </div>
  );
}
