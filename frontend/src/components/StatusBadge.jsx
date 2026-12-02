const colors = {
  open: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  pending_approval: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  approved: "border-sky-300/25 bg-sky-400/10 text-sky-200",
  blocked: "border-rose-300/30 bg-rose-400/10 text-rose-200",
  rejected: "border-white/10 bg-white/[0.06] text-white/55",
  closed: "border-white/10 bg-white/[0.06] text-white/55",
  flagged: "border-rose-300/30 bg-rose-400/10 text-rose-200",
  watch: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  stored: "border-white/10 bg-white/[0.06] text-white/55",
  allowlisted: "border-emerald-300/30 bg-emerald-400/10 text-emerald-200",
  unblocked: "border-sky-300/25 bg-sky-400/10 text-sky-200",
  new: "border-white/10 bg-white/[0.06] text-white/55",
};

export default function StatusBadge({ status }) {
  return (
    <span
      className={
        "inline-flex items-center rounded-full border px-2.5 py-0.5 text-[10px] font-medium uppercase tracking-[0.12em] " +
        (colors[status] ?? "border-white/10 bg-white/[0.06] text-white/55")
      }
    >
      {status ?? "—"}
    </span>
  );
}

