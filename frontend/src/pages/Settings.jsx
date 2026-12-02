import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import Button from "../components/Button";
import Panel from "../components/Panel";

const weightLabels = {
  source_mention: "Source mention",
  honeypot_hit: "Honeypot hit",
  enrichment_malicious: "Enrichment malicious",
};

export default function Settings() {
  const queryClient = useQueryClient();
  const [form, setForm] = useState(null);
  const [notice, setNotice] = useState("");

  const settings = useQuery({
    queryKey: ["settings"],
    queryFn: async () => (await api.get("/settings")).data,
  });

  useEffect(() => {
    if (settings.data) setForm(settings.data);
  }, [settings.data]);

  const save = useMutation({
    mutationFn: async () => (await api.put("/settings", form)).data,
    onSuccess: () => {
      setNotice("Settings saved and audit-logged.");
      ["settings", "stats", "iocs"].forEach((key) =>
        queryClient.invalidateQueries({ queryKey: [key] })
      );
    },
    onError: () => setNotice(""),
  });

  if (!form) return <p className="text-sm text-slate-400">Loading settings…</p>;

  const setWeight = (key, value) =>
    setForm({ ...form, weights: { ...form.weights, [key]: Number(value) } });

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">Settings</h1>
        <p className="text-sm text-slate-400">Scoring thresholds and weights (changes are audit-logged)</p>
      </div>

      {notice && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{notice}</p>}
      {(settings.error || save.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(settings.error || save.error)}</p>
      )}

      <Panel title="Decision thresholds">
        <div className="grid gap-3 text-sm sm:grid-cols-3">
          <label className="flex flex-col gap-1">
            Watch threshold (0–100)
            <input
              type="number"
              min="0"
              max="100"
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={form.watch_threshold}
              onChange={(event) => setForm({ ...form, watch_threshold: Number(event.target.value) })}
            />
          </label>
          <label className="flex flex-col gap-1">
            Flag threshold (0–100)
            <input
              type="number"
              min="0"
              max="100"
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              value={form.flag_threshold}
              onChange={(event) => setForm({ ...form, flag_threshold: Number(event.target.value) })}
            />
          </label>
          <label className="flex flex-col gap-1">
            Auto-block
            <span className="flex h-9 items-center gap-2 rounded border border-slate-700 bg-slate-800 px-2">
              <input
                type="checkbox"
                checked={form.auto_block_enabled}
                onChange={(event) => setForm({ ...form, auto_block_enabled: event.target.checked })}
              />
              <span className="text-slate-300">{form.auto_block_enabled ? "enabled" : "disabled"}</span>
            </span>
          </label>
        </div>
        <p className="mt-2 text-xs text-slate-500">
          Scores at or above the flag threshold are `flagged`; at or above watch are `watch`.
          Auto-block is reserved — human approval is always required in this MVP.
        </p>
      </Panel>

      <Panel title="Scoring weights">
        <div className="grid gap-3 text-sm sm:grid-cols-3">
          {Object.entries(weightLabels).map(([key, label]) => (
            <label key={key} className="flex flex-col gap-1">
              {label}
              <input
                type="number"
                min="0"
                className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
                value={form.weights[key] ?? 0}
                onChange={(event) => setWeight(key, event.target.value)}
              />
            </label>
          ))}
        </div>
        <p className="mt-2 text-xs text-slate-500">
          Weights are merged over the built-in defaults; unlisted tuning keys (caps, corroboration,
          penalties) keep their defaults.
        </p>
      </Panel>

      <div className="flex gap-2">
        <Button onClick={() => save.mutate()} disabled={save.isPending}>
          {save.isPending ? "Saving…" : "Save settings"}
        </Button>
        <Button variant="secondary" onClick={() => settings.data && setForm(settings.data)}>
          Reset
        </Button>
      </div>
    </div>
  );
}
