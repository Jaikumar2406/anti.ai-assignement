const variants = {
  primary:
    "border border-white bg-white text-[#070709] shadow-[0_10px_30px_rgba(0,0,0,0.24)] hover:-translate-y-px hover:bg-[#f1eff7] hover:shadow-[0_14px_36px_rgba(0,0,0,0.32)]",
  secondary:
    "border border-white/20 bg-white/[0.02] text-white/85 hover:-translate-y-px hover:border-white/40 hover:bg-white/[0.06]",
  danger:
    "border border-rose-300/30 bg-rose-400/10 text-rose-200 hover:-translate-y-px hover:border-rose-300/50 hover:bg-rose-400/20",
  success:
    "border border-emerald-300/30 bg-emerald-400/10 text-emerald-200 hover:-translate-y-px hover:border-emerald-300/50 hover:bg-emerald-400/20",
};

export default function Button({ variant = "primary", className = "", children, ...props }) {
  return (
    <button
      className={`inline-flex h-9 items-center justify-center gap-2 rounded-full px-4 text-[12.5px] font-medium transition disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:translate-y-0 disabled:hover:shadow-none ${variants[variant] ?? variants.primary} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
