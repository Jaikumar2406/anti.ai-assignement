export default function Panel({ title, action, children, className = "" }) {
  return (
    <section className={`rounded border border-slate-800 bg-slate-900 p-4 ${className}`}>
      {(title || action) && (
        <div className="mb-3 flex items-center justify-between gap-3">
          {title && <h2 className="font-semibold">{title}</h2>}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}
