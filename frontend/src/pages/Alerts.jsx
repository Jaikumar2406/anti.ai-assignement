import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";
import ScoreBadge from "../components/ScoreBadge";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";

const statuses = ["", "open", "pending_approval", "approved", "rejected", "blocked", "closed"];
const severities = ["", "low", "medium", "high", "critical"];

export default function Alerts() {
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);

  const query = useQuery({
    queryKey: ["alerts", status, severity, page],
    queryFn: async () =>
      (
        await api.get("/alerts", {
          params: { status: status || undefined, severity: severity || undefined, page, page_size: 25 },
        })
      ).data,
  });

  const rows = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / 25));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">Alerts</h1>
        <span className="text-sm text-slate-400">{total} total</span>
      </div>

      <Panel>
        <div className="flex flex-wrap gap-3 text-sm">
          <label className="flex items-center gap-2">
            Status
            <select
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(1);
              }}
            >
              {statuses.map((item) => (
                <option key={item} value={item}>{item || "all"}</option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-2">
            Severity
            <select
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setPage(1);
              }}
            >
              {severities.map((item) => (
                <option key={item} value={item}>{item || "all"}</option>
              ))}
            </select>
          </label>
          <Button variant="secondary" onClick={() => query.refetch()}>Refresh</Button>
        </div>
      </Panel>

      {query.error && <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(query.error)}</p>}

      <Panel>
        <DataTable
          rows={rows}
          rowKey={(row) => row.id}
          empty="No alerts match these filters."
          columns={[
            {
              key: "title",
              label: "Alert",
              render: (row) => (
                <Link to={`/alerts/${row.id}`} className="text-sky-400 hover:underline">
                  {row.title || row.type}
                </Link>
              ),
            },
            { key: "ip", label: "IP" },
            { key: "severity", label: "Severity", render: (row) => <SeverityBadge severity={row.severity} /> },
            { key: "confidence", label: "Score", render: (row) => <ScoreBadge score={row.confidence} /> },
            { key: "status", label: "Status", render: (row) => <StatusBadge status={row.status} /> },
            { key: "created_at", label: "Created", render: (row) => fmtDate(row.created_at) },
          ]}
        />
        <div className="mt-3 flex items-center justify-end gap-2 text-sm">
          <Button variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</Button>
          <span className="text-slate-400">Page {page} of {pages}</span>
          <Button variant="secondary" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>Next</Button>
        </div>
      </Panel>
    </div>
  );
}
