import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";
import ScoreBadge from "../components/ScoreBadge";

const emptyAttack = { attacker_ip: "", honeypot_id: "HP-02", port: "22", attack_type: "ssh_bruteforce" };

export default function HoneypotMatches() {
  const queryClient = useQueryClient();
  const [attack, setAttack] = useState(emptyAttack);
  const [page, setPage] = useState(1);
  const [notice, setNotice] = useState("");

  const matches = useQuery({
    queryKey: ["honeypot-matches"],
    queryFn: async () => (await api.get("/honeypot/matches")).data,
  });

  const events = useQuery({
    queryKey: ["honeypot-events", page],
    queryFn: async () => (await api.get("/honeypot/events", { params: { page, page_size: 25 } })).data,
  });

  const invalidate = () =>
    ["honeypot-matches", "honeypot-events", "alerts", "overview-alerts", "stats"].forEach((key) =>
      queryClient.invalidateQueries({ queryKey: [key] })
    );

  const simulate = useMutation({
    mutationFn: async () =>
      (
        await api.post("/honeypot/events", {
          events: [
            {
              attacker_ip: attack.attacker_ip.trim(),
              honeypot_id: attack.honeypot_id || null,
              port: attack.port ? Number(attack.port) : null,
              attack_type: attack.attack_type || null,
              timestamp: new Date().toISOString(),
            },
          ],
        })
      ).data,
    onSuccess: (data) => {
      setNotice(`Ingested ${data.ingested} event, matched ${data.matched}, alerts created ${data.alerts_created}.`);
      invalidate();
    },
    onError: () => setNotice(""),
  });

  const correlate = useMutation({
    mutationFn: async () => (await api.post("/correlate/run")).data,
    onSuccess: (data) => {
      setNotice(
        data.events_processed === 0
          ? "No new platform events since the last sync — existing matches are already stored."
          : `Correlated ${data.events_processed} platform events, ${data.matches} matches.`
      );
      invalidate();
    },
    onError: () => setNotice(""),
  });

  const eventRows = events.data?.items ?? [];
  const eventTotal = events.data?.total ?? 0;
  const eventPages = Math.max(1, Math.ceil(eventTotal / 25));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">Honeypot Matches</h1>
        <Button variant="secondary" disabled={correlate.isPending} onClick={() => correlate.mutate()}>
          {correlate.isPending ? "Syncing…" : "Sync platform & correlate"}
        </Button>
      </div>

      {notice && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{notice}</p>}
      {(simulate.error || correlate.error || matches.error || events.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">
          {apiError(simulate.error || correlate.error || matches.error || events.error)}
        </p>
      )}

      <Panel title="Matches by attacker">
        <DataTable
          rows={matches.data ?? []}
          rowKey={(row) => row.ioc_id}
          empty="No honeypot matches yet. Simulate an attack or sync the platform."
          columns={[
            { key: "ip", label: "Attacker IP" },
            { key: "confidence", label: "Score", render: (row) => <ScoreBadge score={row.confidence} /> },
            { key: "hits", label: "Hits" },
            { key: "honeypots", label: "Honeypots", render: (row) => row.honeypots.join(", ") || "—" },
            { key: "ports", label: "Ports", render: (row) => row.ports.join(", ") || "—" },
            { key: "attack_types", label: "Attack types", render: (row) => row.attack_types.join(", ") || "—" },
            { key: "last_hit", label: "Last hit", render: (row) => fmtDate(row.last_hit) },
          ]}
        />
      </Panel>

      <Panel title="Simulate an attack">
        <form
          className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-5"
          onSubmit={(event) => {
            event.preventDefault();
            simulate.mutate();
          }}
        >
          <label className="flex flex-col gap-1">
            Attacker IP
            <input
              required
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 font-mono"
              placeholder="45.12.33.9"
              value={attack.attacker_ip}
              onChange={(event) => setAttack({ ...attack, attacker_ip: event.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1">
            Honeypot
            <select
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={attack.honeypot_id}
              onChange={(event) => setAttack({ ...attack, honeypot_id: event.target.value })}
            >
              <option value="HP-01">HP-01</option>
              <option value="HP-02">HP-02</option>
              <option value="HP-03">HP-03</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            Port
            <input
              type="number"
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={attack.port}
              onChange={(event) => setAttack({ ...attack, port: event.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1">
            Attack type
            <input
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={attack.attack_type}
              onChange={(event) => setAttack({ ...attack, attack_type: event.target.value })}
            />
          </label>
          <div className="flex items-end">
            <Button type="submit" disabled={simulate.isPending}>
              {simulate.isPending ? "Sending…" : "Send event"}
            </Button>
          </div>
        </form>
        <p className="mt-2 text-xs text-slate-500">
          Uses the mock platform contract. Events matching a known IoC raise or refresh an alert.
        </p>
      </Panel>

      <Panel title={`Recent events (${eventTotal})`}>
        <DataTable
          rows={eventRows}
          rowKey={(row) => row.id}
          empty="No honeypot events ingested."
          columns={[
            { key: "attacker_ip", label: "Attacker" },
            { key: "honeypot_id", label: "Honeypot" },
            { key: "port", label: "Port" },
            { key: "attack_type", label: "Type" },
            { key: "occurred_at", label: "Occurred", render: (row) => fmtDate(row.occurred_at) },
            {
              key: "matched_ioc_id",
              label: "Matched IoC",
              render: (row) =>
                row.matched_ioc_id != null ? (
                  <span className="text-emerald-400">#{row.matched_ioc_id}</span>
                ) : (
                  <span className="text-slate-500">—</span>
                ),
            },
          ]}
        />
        <div className="mt-3 flex items-center justify-end gap-2 text-sm">
          <Button variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</Button>
          <span className="text-slate-400">Page {page} of {eventPages}</span>
          <Button variant="secondary" disabled={page >= eventPages} onClick={() => setPage((p) => p + 1)}>Next</Button>
        </div>
      </Panel>
    </div>
  );
}
