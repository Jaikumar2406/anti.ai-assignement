import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { useStats } from "../hooks/useStats";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";
import ScoreBadge from "../components/ScoreBadge";
import SeverityBadge from "../components/SeverityBadge";
import StatCard from "../components/StatCard";
import StatusBadge from "../components/StatusBadge";

export default function Overview() {
  const queryClient = useQueryClient();
  const stats = useStats();
  const alerts = useQuery({
    queryKey: ["overview-alerts"],
    queryFn: async () => (await api.get("/alerts", { params: { page_size: 5 } })).data,
  });

  const refreshAll = () =>
    ["stats", "overview-alerts", "alerts"].forEach((key) =>
      queryClient.invalidateQueries({ queryKey: [key] })
    );

  const collect = useMutation({
    mutationFn: async () => (await api.post("/collect/run", {})).data,
    onSuccess: refreshAll,
  });
  const correlate = useMutation({
    mutationFn: async () => (await api.post("/correlate/run")).data,
    onSuccess: refreshAll,
  });

  const data = stats.data;
  const error = stats.error || alerts.error;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Overview</h1>
          <p className="text-sm text-slate-400">Live threat-intel pipeline status</p>
        </div>
        <div className="flex gap-2">
          <Button onClick={() => collect.mutate()} disabled={collect.isPending}>
            {collect.isPending ? "Collecting…" : "Run collection"}
          </Button>
          <Button variant="secondary" onClick={() => correlate.mutate()} disabled={correlate.isPending}>
            {correlate.isPending ? "Correlating…" : "Sync & correlate"}
          </Button>
        </div>
      </div>

      {error && <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(error)}</p>}
      {(collect.error || correlate.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">
          {apiError(collect.error || correlate.error)}
        </p>
      )}
      {collect.data && (
        <p className="text-sm text-emerald-400">
          Collection started — runs {collect.data.run_ids.join(", ") || "none"}
        </p>
      )}
      {correlate.data && (
        <p className="text-sm text-emerald-400">
          Correlated {correlate.data.events_processed} events, {correlate.data.matches} matches.
        </p>
      )}

      {data && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Total IoCs" value={data.iocs_total} />
            <StatCard label="Open alerts" value={data.alerts_open} />
            <StatCard label="Honeypot matches (24h)" value={data.honeypot_matches_24h} />
            <StatCard label="Successful blocks" value={data.blocks_total} />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="IoC status distribution">
              <div className="flex flex-wrap gap-2">
                {Object.entries(data.iocs_by_status).length === 0 && (
                  <span className="text-sm text-slate-500">No IoCs collected yet.</span>
                )}
                {Object.entries(data.iocs_by_status).map(([status, count]) => (
                  <span key={status} className="flex items-center gap-2 rounded bg-slate-800 px-2 py-1 text-sm">
                    <StatusBadge status={status} />
                    {count}
                  </span>
                ))}
              </div>
              <p className="mt-4 text-sm text-slate-400">
                Last collection: {fmtDate(data.last_collection_at)}
              </p>
            </Panel>

            <Panel
              title="Recent alerts"
              action={<Link to="/alerts" className="text-sm text-sky-400 hover:underline">View all</Link>}
            >
              <DataTable
                rows={alerts.data?.items ?? []}
                rowKey={(row) => row.id}
                empty="No alerts yet — run collection and correlation."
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
                ]}
              />
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
