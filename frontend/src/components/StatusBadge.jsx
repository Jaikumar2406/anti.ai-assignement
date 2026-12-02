const colors = {
  open: "bg-amber-700",
  pending_approval: "bg-amber-700",
  approved: "bg-sky-700",
  blocked: "bg-red-700",
  rejected: "bg-slate-600",
  closed: "bg-slate-600",
  flagged: "bg-red-700",
  watch: "bg-amber-700",
  stored: "bg-slate-700",
  allowlisted: "bg-emerald-700",
  unblocked: "bg-sky-700",
  new: "bg-slate-700",
};

export default function StatusBadge({ status }) {
  return (
    <span className={"rounded px-2 py-0.5 text-xs uppercase " + (colors[status] ?? "bg-slate-700")}>
      {status ?? "—"}
    </span>
  );
}
