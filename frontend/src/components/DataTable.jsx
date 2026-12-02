export default function DataTable({ columns, rows, rowKey = (row, index) => index, empty = "No records" }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-[10.5px] uppercase tracking-[0.16em] text-white/35">
          <tr>
            {columns.map((c) => <th key={c.key} className="whitespace-nowrap px-2 py-2 font-medium">{c.label}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-2 py-8 text-center text-sm text-white/35">
                {empty}
              </td>
            </tr>
          ) : (
            rows.map((row, i) => (
              <tr key={rowKey(row, i)} className="border-t border-white/[0.06] transition-colors hover:bg-white/[0.03]">
                {columns.map((c) => (
                  <td key={c.key} className="px-2 py-2.5 text-white/80">
                    {c.render ? c.render(row) : row[c.key]}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
