const colors = {
  low: "border-white/10 bg-white/[0.06] text-white/60",
  medium: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  high: "border-orange-300/25 bg-orange-400/10 text-orange-200",
  critical: "border-rose-300/30 bg-rose-400/10 text-rose-200",
};

export default function SeverityBadge({ severity }) {
  return (
    <span
      className={
        "inline-flex items-center rounded-full border px-2.5 py-0.5 text-[10px] font-medium uppercase tracking-[0.12em] " +
        (colors[severity] ?? "border-white/10 bg-white/[0.06] text-white/60")
      }
    >
      {severity}
    </span>
  );
}

