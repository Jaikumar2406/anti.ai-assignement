import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";
import ScoreBadge from "../components/ScoreBadge";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";

const types = ["", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"];
const statuses = ["", "new", "stored", "watch", "flagged", "pending_approval", "blocked", "rejected", "allowlisted", "unblocked"];
const severities = ["", "low", "medium", "high", "critical"];

export default function IocExplorer() {
  const queryClient = useQueryClient();
  const [filters, setFilters] = useState({
    q: "",
    type: "",
    status: "",
    severity: "",
    min_confidence: "",
    sort: "confidence",
    order: "desc",
  });
  const [page, setPage] = useState(1);
  const [selectedId, setSelectedId] = useState(null);

  const list = useQuery({
    queryKey: ["iocs", filters, page],
    queryFn: async () =>
      (
        await api.get("/iocs", {
          params: {
            q: filters.q || undefined,
            type: filters.type || undefined,
            status: filters.status || undefined,
            severity: filters.severity || undefined,
            min_confidence: filters.min_confidence || undefined,
            sort: filters.sort,
            order: filters.order,
            page,
            page_size: 25,
          },
        })
      ).data,
  });

  const detail = useQuery({
    queryKey: ["ioc", selectedId],
    queryFn: async () => (await api.get(`/iocs/${selectedId}`)).data,
    enabled: selectedId != null,
  });

  const rescore = useMutation({
    mutationFn: async () => (await api.post(`/iocs/${selectedId}/rescore`)).data,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["ioc", selectedId] });
      queryClient.invalidateQueries({ queryKey: ["iocs"] });
      queryClient.invalidateQueries({ queryKey: ["stats"] });
    },
  });

  const update = (key) => (event) => {
    setFilters((current) => ({ ...current, [key]: event.target.value }));
    setPage(1);
  };

  const rows = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / 25));
  const ioc = detail.data;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">IoC Explorer</h1>
        <span className="text-sm text-slate-400">{total} indicators</span>
      </div>

      <Panel>
        <div className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1">
            Search value
            <input
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              placeholder="45.12.33.9"
              value={filters.q}
              onChange={update("q")}
            />
          </label>
          <label className="flex flex-col gap-1">
            Type
            <select className="rounded border border-slate-700 bg-slate-800 px-2 py-1" value={filters.type} onChange={update("type")}>
              {types.map((item) => <option key={item} value={item}>{item || "all"}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            Status
            <select className="rounded border border-slate-700 bg-slate-800 px-2 py-1" value={filters.status} onChange={update("status")}>
              {statuses.map((item) => <option key={item} value={item}>{item || "all"}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            Severity
            <select className="rounded border border-slate-700 bg-slate-800 px-2 py-1" value={filters.severity} onChange={update("severity")}>
              {severities.map((item) => <option key={item} value={item}>{item || "all"}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            Min score
            <input
              type="number"
              min="0"
              max="100"
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={filters.min_confidence}
              onChange={update("min_confidence")}
            />
          </label>
          <label className="flex flex-col gap-1">
            Sort by
            <select className="rounded border border-slate-700 bg-slate-800 px-2 py-1" value={filters.sort} onChange={update("sort")}>
              <option value="confidence">confidence</option>
              <option value="last_seen">last seen</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            Order
            <select className="rounded border border-slate-700 bg-slate-800 px-2 py-1" value={filters.order} onChange={update("order")}>
              <option value="desc">desc</option>
              <option value="asc">asc</option>
            </select>
          </label>
          <div className="flex items-end">
            <Button variant="secondary" onClick={() => list.refetch()}>Refresh</Button>
          </div>
        </div>
      </Panel>

      {list.error && <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(list.error)}</p>}

      <Panel>
        <DataTable
          rows={rows}
          rowKey={(row) => row.id}
          empty="No IoCs match these filters."
          columns={[
            {
              key: "value",
              label: "Value",
              render: (row) => (
                <button className="font-mono text-sky-400 hover:underline" onClick={() => setSelectedId(row.id)}>
                  {row.value}
                </button>
              ),
            },
            { key: "type", label: "Type" },
            { key: "threat_category", label: "Category" },
            { key: "threat_actor", label: "Actor" },
            { key: "confidence", label: "Score", render: (row) => <ScoreBadge score={row.confidence} /> },
            { key: "severity", label: "Severity", render: (row) => <SeverityBadge severity={row.severity} /> },
            { key: "status", label: "Status", render: (row) => <StatusBadge status={row.status} /> },
            { key: "honeypot_hit_count", label: "HP hits" },
            { key: "last_seen", label: "Last seen", render: (row) => fmtDate(row.last_seen) },
          ]}
        />
        <div className="mt-3 flex items-center justify-end gap-2 text-sm">
          <Button variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</Button>
          <span className="text-slate-400">Page {page} of {pages}</span>
          <Button variant="secondary" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>Next</Button>
        </div>
      </Panel>

      {selectedId != null && (
        <Panel
          title={`IoC detail${ioc ? `: ${ioc.value}` : ""}`}
          action={
            <div className="flex gap-2">
              <Button variant="secondary" disabled={rescore.isPending} onClick={() => rescore.mutate()}>
                {rescore.isPending ? "Rescoring…" : "Enrich & rescore"}
              </Button>
              <Button variant="secondary" onClick={() => setSelectedId(null)}>Close</Button>
            </div>
          }
        >
          {detail.error && <p className="text-sm text-red-300">{apiError(detail.error)}</p>}
          {rescore.error && <p className="text-sm text-red-300">{apiError(rescore.error)}</p>}
          {ioc && (
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-2 text-sm">
                <div className="flex justify-between gap-3"><span className="text-slate-400">Value</span><span className="font-mono">{ioc.value}</span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Type</span><span>{ioc.type}</span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Category / actor</span><span>{ioc.threat_category} / {ioc.threat_actor || "—"}</span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Technique</span><span>{ioc.technique || "—"}</span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Status</span><StatusBadge status={ioc.status} /></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Score / severity</span><span><ScoreBadge score={ioc.confidence} /> <SeverityBadge severity={ioc.severity} /></span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">Sources</span><span className="text-right">{ioc.source_count}</span></div>
                <div className="flex justify-between gap-3"><span className="text-slate-400">First / last seen</span><span className="text-right">{fmtDate(ioc.first_seen)}<br />{fmtDate(ioc.last_seen)}</span></div>
                {ioc.context && <p className="rounded bg-slate-800 p-2 text-xs text-slate-300">{ioc.context}</p>}
                {ioc.geo && (
                  <p className="text-xs text-slate-400">
                    Geo: {[ioc.geo.country, ioc.geo.asn, ioc.geo.org].filter(Boolean).join(" · ")}
                  </p>
                )}
              </div>
              <div className="space-y-4">
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-300">Score breakdown</h3>
                  <table className="w-full text-left text-sm">
                    <tbody>
                      {(ioc.score_breakdown || []).length === 0 && (
                        <tr><td className="py-2 text-slate-500">No breakdown recorded.</td></tr>
                      )}
                      {(ioc.score_breakdown || []).map((item) => (
                        <tr key={item.factor} className="border-t border-slate-800">
                          <td className="py-1 font-mono text-xs">{item.factor}</td>
                          <td className={"py-1 text-right " + (item.points < 0 ? "text-red-400" : "text-emerald-400")}>
                            {item.points > 0 ? `+${item.points}` : item.points}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-300">Sightings</h3>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {(ioc.sightings || []).length === 0 && <li className="text-slate-500">None</li>}
                    {(ioc.sightings || []).map((item) => (
                      <li key={`${item.source}-${item.seen_at}`}>
                        <span className="text-sky-400">{item.source}</span> · {fmtDate(item.seen_at)}
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="mb-1 text-sm font-semibold text-slate-300">Enrichments</h3>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {(ioc.enrichments || []).length === 0 && <li className="text-slate-500">None (providers may be disabled without API keys)</li>}
                    {(ioc.enrichments || []).map((item) => (
                      <li key={`${item.provider}-${item.fetched_at}`}>
                        <span className="text-sky-400">{item.provider}</span> · {item.verdict}
                        {item.provider_score != null ? ` (${item.provider_score})` : ""} · {fmtDate(item.fetched_at)}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
