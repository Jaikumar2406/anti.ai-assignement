const variants = {
  primary: "bg-sky-600 hover:bg-sky-500 text-white",
  secondary: "border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-100",
  danger: "bg-red-700 hover:bg-red-600 text-white",
  success: "bg-emerald-700 hover:bg-emerald-600 text-white",
};

export default function Button({ variant = "primary", className = "", children, ...props }) {
  return (
    <button
      className={`rounded px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${variants[variant] ?? variants.primary} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
