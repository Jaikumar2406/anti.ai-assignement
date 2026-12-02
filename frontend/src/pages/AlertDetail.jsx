import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import Panel from "../components/Panel";
import ScoreBadge from "../components/ScoreBadge";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";

export default function AlertDetail() {
  const { id } = useParams();
  const queryClient = useQueryClient();
  const [actor, setActor] = useState("analyst1");
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState("");

  const alert = useQuery({
    queryKey: ["alert", id],
    queryFn: async () => (await api.get(`/alerts/${id}`)).data,
  });

  const act = useMutation({
    mutationFn: async ({ kind, body }) => (await api.post(`/alerts/${id}/${kind}`, body)).data,
    onSuccess: (data) => {
      setMessage(`Action "${data.action}" completed for ${data.ip}.`);
      ["alert", "alerts", "overview-alerts", "stats", "blocks"].forEach((key) =>
        queryClient.invalidateQueries({ queryKey: [key] })
      );
    },
    onError: () => setMessage(""),
  });

  if (alert.isLoading) return <p className="text-sm text-slate-400">Loading alert…</p>;
  if (alert.error) return <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(alert.error)}</p>;
  const data = alert.data;
  const hits = data.honeypot_hits || {};
  const canAct = (data.actions || []).length > 0;

  const submit = (kind) => {
    const body =
      kind === "approve"
        ? { approved_by: actor, reason }
        : kind === "reject"
          ? { rejected_by: actor, reason }
          : { added_by: actor, reason };
    setMessage("");
    act.mutate({ kind, body });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link to="/alerts" className="text-sm text-sky-400 hover:underline">← Alerts</Link>
          <h1 className="mt-1 text-xl font-semibold">{data.title || data.type}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
            <StatusBadge status={data.status} />
            <SeverityBadge severity={data.severity} />
            <ScoreBadge score={data.confidence} />
            <span className="font-mono text-slate-300">{data.ip}</span>
            <span className="text-slate-500">raised {fmtDate(data.created_at)}</span>
          </div>
        </div>
      </div>

      {message && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{message}</p>}
      {act.error && <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(act.error)}</p>}
      {data.resolved_by && (
        <p className="text-sm text-slate-400">
          Resolved by {data.resolved_by} at {fmtDate(data.resolved_at)}
        </p>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="Indicator" className="lg:col-span-1">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Value</dt><dd className="font-mono">{data.ioc?.value}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Category</dt><dd>{data.ioc?.threat_category || "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Actor</dt><dd>{data.ioc?.threat_actor || "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">IoC status</dt><dd><StatusBadge status={data.ioc?.status} /></dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Sources</dt><dd className="text-right">{(data.sources || []).join(", ") || "—"}</dd></div>
          </dl>

          <h3 className="mt-4 text-sm font-semibold text-slate-300">Honeypot activity</h3>
          <dl className="mt-2 space-y-2 text-sm">
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Total hits</dt><dd>{hits.total ?? 0}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Honeypots</dt><dd className="text-right">{(hits.honeypots || []).join(", ") || "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Ports</dt><dd className="text-right">{(hits.ports || []).join(", ") || "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Attack types</dt><dd className="text-right">{(hits.attack_types || []).join(", ") || "—"}</dd></div>
          </dl>
        </Panel>

        <Panel title="Score breakdown" className="lg:col-span-2">
          <table className="w-full text-left text-sm">
            <thead className="text-slate-400">
              <tr><th className="py-1 font-medium">Factor</th><th className="py-1 text-right font-medium">Points</th></tr>
            </thead>
            <tbody>
              {(data.score_breakdown || []).length === 0 && (
                <tr><td colSpan={2} className="py-4 text-center text-slate-500">No breakdown recorded.</td></tr>
              )}
              {(data.score_breakdown || []).map((item) => (
                <tr key={item.factor} className="border-t border-slate-800">
                  <td className="py-1 font-mono text-xs">{item.factor}</td>
                  <td className={"py-1 text-right " + (item.points < 0 ? "text-red-400" : "text-emerald-400")}>
                    {item.points > 0 ? `+${item.points}` : item.points}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>

      <Panel title="Decision">
        {canAct ? (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-3">
              <label className="flex items-center gap-2 text-sm">
                Analyst
                <input
                  className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
                  value={actor}
                  onChange={(event) => setActor(event.target.value)}
                />
              </label>
              <label className="flex flex-1 items-center gap-2 text-sm">
                Reason
                <input
                  className="min-w-48 flex-1 rounded border border-slate-700 bg-slate-800 px-2 py-1"
                  placeholder="Why are you taking this action?"
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="danger" disabled={act.isPending} onClick={() => submit("approve")}>
                Approve &amp; block
              </Button>
              <Button variant="secondary" disabled={act.isPending} onClick={() => submit("reject")}>
                Reject
              </Button>
              <Button variant="success" disabled={act.isPending} onClick={() => submit("allowlist")}>
                Allowlist
              </Button>
            </div>
            <p className="text-xs text-slate-500">
              Approving calls the mock platform adapter. Allowlisted IPs are always refused.
            </p>
          </div>
        ) : (
          <p className="text-sm text-slate-400">This alert is already resolved; no actions available.</p>
        )}
      </Panel>
    </div>
  );
}
