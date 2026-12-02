const colors = {
  low: "bg-slate-700",
  medium: "bg-yellow-700",
  high: "bg-orange-700",
  critical: "bg-red-700",
};

export default function SeverityBadge({ severity }) {
  return (
    <span className={"rounded px-2 py-0.5 text-xs uppercase " + (colors[severity] ?? "bg-slate-700")}>
      {severity}
    </span>
  );
}
