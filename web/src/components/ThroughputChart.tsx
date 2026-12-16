import type { ThroughputPoint } from "../types";

interface Props {
  points: ThroughputPoint[];
}

export function ThroughputChart({ points }: Props) {
  const width = 640;
  const height = 180;
  const pad = 16;

  const data = points.length >= 2 ? points : [
    { timestamp: "", rx_mbps: 0, tx_mbps: 0, flows_per_sec: 0, xdp_drops: 0 },
    { timestamp: "", rx_mbps: 0, tx_mbps: 0, flows_per_sec: 0, xdp_drops: 0 },
  ];

  const maxVal = Math.max(
    10,
    ...data.map((d) => Math.max(d.rx_mbps, d.tx_mbps))
  );

  const toCoords = (getter: (p: ThroughputPoint) => number) =>
    data.map((d, i) => {
      const x = pad + (i / (data.length - 1)) * (width - pad * 2);
      const y = height - pad - (getter(d) / maxVal) * (height - pad * 2);
      return [x, y] as const;
    });

  const rxCoords = toCoords((d) => d.rx_mbps);
  const txCoords = toCoords((d) => d.tx_mbps);

  const linePath = (coords: ReadonlyArray<readonly [number, number]>) =>
    coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");

  const areaPath = (coords: ReadonlyArray<readonly [number, number]>) => {
    const line = linePath(coords);
    const lastX = coords[coords.length - 1][0].toFixed(1);
    const firstX = coords[0][0].toFixed(1);
    const baseY = (height - pad).toFixed(1);
    return `${line} L${lastX},${baseY} L${firstX},${baseY} Z`;
  };

  const latest = data[data.length - 1];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1.5 text-emerald-400 font-medium">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
            RX Download: {latest.rx_mbps.toFixed(1)} Mbps
          </span>
          <span className="flex items-center gap-1.5 text-cyan-400 font-medium">
            <span className="h-2.5 w-2.5 rounded-full bg-cyan-400" />
            TX Upload: {latest.tx_mbps.toFixed(1)} Mbps
          </span>
        </div>
        <span className="text-slate-400 font-mono">
          Scale: 0 – {maxVal.toFixed(0)} Mbps • {latest.flows_per_sec} flows/s
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-44 rounded-lg bg-slate-950/70 border border-slate-800/80"
        preserveAspectRatio="none"
      >
        <defs>
          <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#10b981" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#10b981" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {[0.25, 0.5, 0.75].map((ratio) => {
          const y = pad + ratio * (height - pad * 2);
          return (
            <line
              key={ratio}
              x1={pad}
              x2={width - pad}
              y1={y}
              y2={y}
              stroke="#1e293b"
              strokeDasharray="4 4"
            />
          );
        })}

        <path d={areaPath(rxCoords)} fill="url(#rxGrad)" />
        <path d={linePath(rxCoords)} fill="none" stroke="#10b981" strokeWidth="2.2" />

        <path d={areaPath(txCoords)} fill="url(#txGrad)" />
        <path d={linePath(txCoords)} fill="none" stroke="#22d3ee" strokeWidth="2" />
      </svg>
    </div>
  );
}
