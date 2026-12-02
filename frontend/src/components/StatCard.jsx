export default function StatCard({ label, value }) {
  return (
    <div className="dwio-panel relative overflow-hidden rounded-2xl p-5">
      <div className="pointer-events-none absolute -right-8 -top-10 h-24 w-24 rounded-full bg-fuchsia-400/10 blur-2xl" />
      <div className="text-[10.5px] font-medium uppercase tracking-[0.17em] text-white/40">{label}</div>
      <div className="mt-2 bg-gradient-to-r from-white via-white to-violet-200 bg-clip-text font-display text-3xl font-light text-transparent">
        {value}
      </div>
    </div>
  );
}
