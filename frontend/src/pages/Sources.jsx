import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import Panel from "../components/Panel";

function SourceRow({ source, onSave, saving, onCollect, collecting }) {
  const [reliability, setReliability] = useState(source.reliability);
  const [interval, setInterval] = useState(source.interval_minutes);

  useEffect(() => {
    setReliability(source.reliability);
    setInterval(source.interval_minutes);
  }, [source.reliability, source.interval_minutes]);

  const dirty = Number(reliability) !== source.reliability || Number(interval) !== source.interval_minutes;

  return (
    <tr className="border-t border-slate-800">
      <td className="px-2 py-2">
        <div className="font-medium">{source.name}</div>
        <div className="text-xs text-slate-500">{source.type}</div>
      </td>
      <td className="px-2 py-2">
        <button
          className={"rounded px-2 py-0.5 text-xs " + (source.enabled ? "bg-emerald-700" : "bg-slate-700")}
          onClick={() => onSave({ enabled: !source.enabled })}
          disabled={saving}
        >
          {source.enabled ? "enabled" : "disabled"}
        </button>
      </td>
      <td className="px-2 py-2">
        <input
          type="number"
          min="0"
          max="1"
          step="0.05"
          className="w-20 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-sm"
          value={reliability}
          onChange={(event) => setReliability(event.target.value)}
        />
      </td>
      <td className="px-2 py-2">
        <input
          type="number"
          min="1"
          className="w-20 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-sm"
          value={interval}
          onChange={(event) => setInterval(event.target.value)}
        />
      </td>
      <td className="px-2 py-2 text-xs text-slate-400">{fmtDate(source.last_run_at)}</td>
      <td className="px-2 py-2">
        <div className="flex justify-end gap-2">
          <Button
            variant="secondary"
            disabled={!dirty || saving}
            onClick={() => onSave({ reliability: Number(reliability), interval_minutes: Number(interval) })}
          >
            Save
          </Button>
          <Button disabled={collecting} onClick={() => onCollect(source.name)}>
            Collect
          </Button>
        </div>
      </td>
    </tr>
  );
}

export default function Sources() {
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState("");

  const sources = useQuery({
    queryKey: ["sources"],
    queryFn: async () => (await api.get("/sources")).data,
  });

  const update = useMutation({
    mutationFn: async ({ id, patch }) => (await api.patch(`/sources/${id}`, patch)).data,
    onSuccess: () => {
      setNotice("Source updated.");
      queryClient.invalidateQueries({ queryKey: ["sources"] });
    },
    onError: () => setNotice(""),
  });

  const collect = useMutation({
    mutationFn: async (name) => (await api.post("/collect/run", { sources: [name] })).data,
    onSuccess: (data) => {
      setNotice(`Collection started (runs ${data.run_ids.join(", ")}). Refresh IoCs shortly.`);
      ["sources", "stats", "iocs", "overview-alerts", "alerts"].forEach((key) =>
        queryClient.invalidateQueries({ queryKey: [key] })
      );
    },
    onError: () => setNotice(""),
  });

  const rows = sources.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Sources</h1>
          <p className="text-sm text-slate-400">Enable feeds and tune their reliability weight</p>
        </div>
        <span className="text-sm text-slate-400">{rows.length} sources</span>
      </div>

      {notice && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{notice}</p>}
      {(sources.error || update.error || collect.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">
          {apiError(sources.error || update.error || collect.error)}
        </p>
      )}

      <Panel>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-slate-400">
              <tr>
                <th className="px-2 py-2 font-medium">Source</th>
                <th className="px-2 py-2 font-medium">State</th>
                <th className="px-2 py-2 font-medium">Reliability</th>
                <th className="px-2 py-2 font-medium">Interval (min)</th>
                <th className="px-2 py-2 font-medium">Last run</th>
                <th className="px-2 py-2" />
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && (
                <tr><td colSpan={6} className="px-2 py-6 text-center text-slate-500">No sources configured.</td></tr>
              )}
              {rows.map((source) => (
                <SourceRow
                  key={source.id}
                  source={source}
                  saving={update.isPending}
                  collecting={collect.isPending}
                  onSave={(patch) => update.mutate({ id: source.id, patch })}
                  onCollect={(name) => collect.mutate(name)}
                />
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
