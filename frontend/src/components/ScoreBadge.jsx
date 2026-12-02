export default function ScoreBadge({ score }) {
  return (
    <span className="inline-flex items-center rounded-full border border-white/10 bg-white/[0.05] px-2.5 py-0.5 font-mono text-xs text-white/80">
      {score}
    </span>
  );
}
