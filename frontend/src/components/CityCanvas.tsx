import { useEffect, useRef, useState } from "react";
import * as PIXI from "pixi.js";
import type { OnuState, OnuTopologyNode, PacketPulse } from "../types";

interface CityCanvasProps {
  side: "naive" | "qrevive";
  topology: OnuTopologyNode[];
  statesRef: React.MutableRefObject<OnuState[]>;
  pulses: PacketPulse[];
  onSelectOnu: (onuId: string) => void;
}

const STATE_COLORS: Record<OnuState, number> = {
  offline: 0x334155,
  waiting: 0xf59e0b,
  congested: 0xf43f5e,
  encrypted: 0x10b981,
};

interface Particle {
  sprite: PIXI.Sprite;
  sx: number;
  sy: number;
  ex: number;
  ey: number;
  progress: number;
  speed: number;
}

export function CityCanvas({
  side,
  topology,
  statesRef,
  pulses,
  onSelectOnu,
}: CityCanvasProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  // Pixi init is async: topology/particle effects must re-run once the renderer exists
  const [ready, setReady] = useState(false);
  const appRef = useRef<PIXI.Application | null>(null);
  const spritesRef = useRef<PIXI.Sprite[]>([]);
  const particlesRef = useRef<Particle[]>([]);
  const particleLayerRef = useRef<PIXI.Container | null>(null);
  const particleTexRef = useRef<PIXI.Texture | null>(null);
  const dimsRef = useRef<{ w: number; h: number }>({ w: 600, h: 410 });
  const topoRef = useRef<OnuTopologyNode[]>(topology);
  topoRef.current = topology;

  // Initialize PixiJS Application once
  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    let destroyed = false;

    const app = new PIXI.Application();
    const w = Math.max(host.clientWidth || 560, 420);
    const h = Math.max(host.clientHeight || 410, 360);
    dimsRef.current = { w, h };

    app
      .init({
        width: w,
        height: h,
        backgroundAlpha: 0,
        antialias: true,
        resolution: Math.min(window.devicePixelRatio || 1, 2),
        autoDensity: true,
      })
      .then(() => {
        if (destroyed) {
          app.destroy(true);
          return;
        }
        appRef.current = app;
        host.innerHTML = "";
        host.appendChild(app.canvas);
        app.canvas.style.width = "100%";
        app.canvas.style.height = "100%";
        app.canvas.style.cursor = "crosshair";

        // Generate crisp circle texture for GPU-batched sprites (60 fps up to 50k dots)
        const g = new PIXI.Graphics();
        g.circle(8, 8, 7);
        g.fill({ color: 0xffffff });
        particleTexRef.current = app.renderer.generateTexture(g);
        g.destroy();

        const bgLayer = new PIXI.Container();
        const onuLayer = new PIXI.Container();
        const pLayer = new PIXI.Container();
        const oltLayer = new PIXI.Container();
        app.stage.addChild(bgLayer, onuLayer, pLayer, oltLayer);
        particleLayerRef.current = pLayer;
        setReady(true);

        // Ticker updates dot tints + moves packet particles along glowing control pipe
        app.ticker.add((ticker) => {
          const dt = ticker.deltaMS / 1000;
          const states = statesRef.current;
          const sprites = spritesRef.current;
          for (let i = 0; i < sprites.length; i++) {
            const st = states[i] || "offline";
            const targetTint = STATE_COLORS[st];
            if (sprites[i].tint !== targetTint) {
              sprites[i].tint = targetTint;
            }
          }

          const parts = particlesRef.current;
          for (let i = parts.length - 1; i >= 0; i--) {
            const p = parts[i];
            p.progress += p.speed * dt;
            if (p.progress >= 1) {
              pLayer.removeChild(p.sprite);
              p.sprite.destroy();
              parts.splice(i, 1);
            } else {
              p.sprite.x = p.sx + (p.ex - p.sx) * p.progress;
              p.sprite.y = p.sy + (p.ey - p.sy) * p.progress;
              p.sprite.alpha = 1 - p.progress * 0.45;
            }
          }
        });

        // Click to inspect nearest ONU
        app.canvas.addEventListener("click", (ev) => {
          const rect = app.canvas.getBoundingClientRect();
          const nx = (ev.clientX - rect.left) / rect.width;
          const ny = (ev.clientY - rect.top) / rect.height;
          let bestId: string | null = null;
          let bestDist = 0.04 * 0.04;
          for (const node of topoRef.current) {
            const dx = node.x - nx;
            const dy = node.y - ny;
            const d2 = dx * dx + dy * dy;
            if (d2 < bestDist) {
              bestDist = d2;
              bestId = node.id;
            }
          }
          if (bestId) {
            onSelectOnu(bestId);
          }
        });
      });

    return () => {
      destroyed = true;
      setReady(false);
      spritesRef.current = [];
      particlesRef.current = [];
      if (appRef.current) {
        appRef.current.destroy(true);
        appRef.current = null;
      }
    };
  }, [onSelectOnu, statesRef]);

  // Rebuild city fibre topology whenever topology changes
  useEffect(() => {
    const app = appRef.current;
    const tex = particleTexRef.current;
    if (!app || !tex || topology.length === 0) return;

    const { w, h } = dimsRef.current;
    const cx = w * 0.5;
    const cy = h * 0.5;

    const bgLayer = app.stage.children[0] as PIXI.Container;
    const onuLayer = app.stage.children[1] as PIXI.Container;
    const oltLayer = app.stage.children[3] as PIXI.Container;

    bgLayer.removeChildren().forEach((c) => c.destroy());
    onuLayer.removeChildren().forEach((c) => c.destroy());
    oltLayer.removeChildren().forEach((c) => c.destroy());
    spritesRef.current = [];

    const numPorts = Math.max(1, Math.max(...topology.map((t) => t.port)) + 1);
    const linesG = new PIXI.Graphics();

    // Draw subtle grid + splitter trunks + glowing control pipe ring
    const pipeColor = side === "naive" ? 0xf43f5e : 0x22d3ee;
    for (let p = 0; p < Math.min(numPorts, 48); p++) {
      const ang = (2 * Math.PI * p) / numPorts;
      const sx = cx + Math.cos(ang) * w * 0.24;
      const sy = cy + Math.sin(ang) * h * 0.24;
      // Glowing control pipe trunk
      linesG.moveTo(cx, cy);
      linesG.lineTo(sx, sy);
      linesG.stroke({ width: 2.2, color: pipeColor, alpha: 0.22 });
      // Splitter node
      linesG.circle(sx, sy, 3.2);
      linesG.fill({ color: 0x38bdf8, alpha: 0.65 });
    }

    // Sample drop fibres (cap visual lines at 350 for cleanliness)
    const fibreStep = Math.max(1, Math.floor(topology.length / 350));
    for (let i = 0; i < topology.length; i += fibreStep) {
      const n = topology[i];
      const ang = (2 * Math.PI * n.port) / numPorts;
      const sx = cx + Math.cos(ang) * w * 0.24;
      const sy = cy + Math.sin(ang) * h * 0.24;
      linesG.moveTo(sx, sy);
      linesG.lineTo(n.x * w, n.y * h);
      linesG.stroke({ width: 0.7, color: 0x1e293b, alpha: 0.55 });
    }
    bgLayer.addChild(linesG);

    // ONU dots as lightweight GPU sprites
    const dotScale = topology.length > 5000 ? 0.19 : topology.length > 1500 ? 0.27 : 0.36;
    const sprites: PIXI.Sprite[] = [];
    const tierIcons: OnuTopologyNode[] = [];
    for (let i = 0; i < topology.length; i++) {
      const n = topology[i];
      const sp = new PIXI.Sprite(tex);
      sp.anchor.set(0.5);
      sp.x = n.x * w;
      sp.y = n.y * h;
      sp.scale.set(n.tier === 1 ? dotScale * 1.65 : n.tier === 2 ? dotScale * 1.25 : dotScale);
      sp.tint = STATE_COLORS[statesRef.current[i] || "offline"];
      onuLayer.addChild(sp);
      sprites.push(sp);
      if (n.tier === 1 || (n.tier === 2 && tierIcons.length < 24)) {
        tierIcons.push(n);
      }
    }
    spritesRef.current = sprites;

    // Labelled Tier-1 / Tier-2 buildings (🏥 🚨 🏦)
    let t1Idx = 0;
    for (const b of tierIcons.slice(0, 20)) {
      const label = b.tier === 1 ? (t1Idx++ % 2 === 0 ? "🏥" : "🚨") : "🏦";
      const txt = new PIXI.Text({
        text: label,
        style: { fontSize: b.tier === 1 ? 13 : 10 },
      });
      txt.anchor.set(0.5);
      txt.x = b.x * w;
      txt.y = b.y * h - 8;
      oltLayer.addChild(txt);
    }

    // Central OLT Hub
    const oltG = new PIXI.Graphics();
    oltG.circle(cx, cy, 17);
    oltG.fill({ color: 0x0f172a });
    oltG.stroke({ width: 2.5, color: pipeColor, alpha: 0.95 });
    oltLayer.addChild(oltG);
    const oltTxt = new PIXI.Text({
      text: "OLT",
      style: {
        fontFamily: "Inter, sans-serif",
        fontSize: 9,
        fontWeight: "800",
        fill: 0xe2e8f0,
      },
    });
    oltTxt.anchor.set(0.5);
    oltTxt.x = cx;
    oltTxt.y = cy;
    oltLayer.addChild(oltTxt);
  }, [topology, side, statesRef, ready]);

  // Spawn byte-proportional packet particles on the glowing pipe
  useEffect(() => {
    const pLayer = particleLayerRef.current;
    const tex = particleTexRef.current;
    const topologyNodes = topoRef.current;
    if (!pLayer || !tex || pulses.length === 0 || topologyNodes.length === 0) return;

    const { w, h } = dimsRef.current;
    const cx = w * 0.5;
    const cy = h * 0.5;
    const numPorts = Math.max(1, Math.max(...topologyNodes.map((t) => t.port)) + 1);

    for (const p of pulses.slice(0, 18)) {
      if (particlesRef.current.length > 75) break;
      const ang = (2 * Math.PI * p.port_id) / numPorts;
      const sxPort = cx + Math.cos(ang) * w * 0.24;
      const syPort = cy + Math.sin(ang) * h * 0.24;

      const sp = new PIXI.Sprite(tex);
      sp.anchor.set(0.5);
      // Size proportional to real wire bytes (PQC 1244 B looks visibly huge vs RESUME 31-63 B)
      const radiusFactor = Math.max(0.28, Math.min(1.5, Math.sqrt(p.size_bytes) / 26));
      sp.scale.set(radiusFactor);
      sp.tint = p.dropped
        ? 0xf43f5e
        : p.msg_type.startsWith("FULL_KEX")
          ? 0xf59e0b
          : 0x22d3ee;

      const fromOnu = p.direction === "up";
      const startX = fromOnu ? sxPort : cx;
      const startY = fromOnu ? syPort : cy;
      const endX = fromOnu ? cx : sxPort;
      const endY = fromOnu ? cy : syPort;
      sp.x = startX;
      sp.y = startY;
      pLayer.addChild(sp);

      particlesRef.current.push({
        sprite: sp,
        sx: startX,
        sy: startY,
        ex: endX,
        ey: endY,
        progress: 0,
        speed: 1.8,
      });
    }
  }, [pulses, ready]);

  return <div ref={hostRef} className="canvas-wrap" />;
}
