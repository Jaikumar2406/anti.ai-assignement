import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";

export default function Allowlist() {
  const queryClient = useQueryClient();
  const [form, setForm] = useState({ cidr: "", reason: "" });
  const [notice, setNotice] = useState("");

  const entries = useQuery({
    queryKey: ["allowlist"],
    queryFn: async () => (await api.get("/allowlist")).data,
  });

  const invalidate = () =>
    ["allowlist", "iocs", "stats", "check"].forEach((key) =>
      queryClient.invalidateQueries({ queryKey: [key] })
    );

  const add = useMutation({
    mutationFn: async () =>
      (await api.post("/allowlist", { cidr: form.cidr.trim(), reason: form.reason || null, created_by: "analyst1" })).data,
    onSuccess: (data) => {
      setNotice(`Added ${data.cidr}. Matching IoCs were rescored.`);
      setForm({ cidr: "", reason: "" });
      invalidate();
    },
    onError: () => setNotice(""),
  });

  const remove = useMutation({
    mutationFn: async (id) => (await api.delete(`/allowlist/${id}`)).data,
    onSuccess: () => {
      setNotice("Allowlist entry removed.");
      invalidate();
    },
    onError: () => setNotice(""),
  });

  const rows = entries.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Allowlist</h1>
          <p className="text-sm text-slate-400">Allowlisted IPs are scored 0 and can never be blocked</p>
        </div>
        <span className="text-sm text-slate-400">{rows.length} entries</span>
      </div>

      {notice && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{notice}</p>}
      {(add.error || remove.error || entries.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">
          {apiError(add.error || remove.error || entries.error)}
        </p>
      )}

      <Panel title="Add entry">
        <form
          className="grid gap-3 text-sm sm:grid-cols-3"
          onSubmit={(event) => {
            event.preventDefault();
            add.mutate();
          }}
        >
          <label className="flex flex-col gap-1">
            IP or CIDR
            <input
              required
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 font-mono"
              placeholder="203.0.113.0/24"
              value={form.cidr}
              onChange={(event) => setForm({ ...form, cidr: event.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1">
            Reason
            <input
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1"
              placeholder="Own infrastructure"
              value={form.reason}
              onChange={(event) => setForm({ ...form, reason: event.target.value })}
            />
          </label>
          <div className="flex items-end">
            <Button type="submit" disabled={add.isPending}>
              {add.isPending ? "Adding…" : "Add to allowlist"}
            </Button>
          </div>
        </form>
      </Panel>

      <Panel title="Entries">
        <DataTable
          rows={rows}
          rowKey={(row) => row.id}
          empty="Allowlist is empty."
          columns={[
            { key: "cidr", label: "CIDR", render: (row) => <span className="font-mono">{row.cidr}</span> },
            { key: "reason", label: "Reason", render: (row) => row.reason || "—" },
            { key: "origin", label: "Origin" },
            { key: "created_by", label: "Added by", render: (row) => row.created_by || "—" },
            { key: "created_at", label: "Added", render: (row) => fmtDate(row.created_at) },
            {
              key: "actions",
              label: "",
              render: (row) =>
                row.origin === "protected_asset" ? (
                  <span className="text-xs text-slate-500">protected</span>
                ) : (
                  <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate(row.id)}>
                    Remove
                  </Button>
                ),
            },
          ]}
        />
      </Panel>
    </div>
  );
}
