export default function Panel({ title, action, children, className = "" }) {
  return (
    <section className={`dwio-panel rounded-2xl p-5 ${className}`}>
      {(title || action) && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          {title && <h2 className="text-[13px] font-medium text-white/90">{title}</h2>}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}
