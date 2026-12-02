import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { apiError } from "../api/errors";
import { fmtDate } from "../utils/format";
import Button from "../components/Button";
import DataTable from "../components/DataTable";
import Panel from "../components/Panel";

const resultColors = {
  success: "text-emerald-400",
  failed: "text-red-400",
  refused_allowlisted: "text-amber-400",
};

export default function Blocks() {
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [notice, setNotice] = useState("");

  const blocks = useQuery({
    queryKey: ["blocks", page],
    queryFn: async () => (await api.get("/blocks", { params: { page, page_size: 25 } })).data,
  });

  const unblock = useMutation({
    mutationFn: async (ip) =>
      (
        await api.post(`/blocks/${encodeURIComponent(ip)}/unblock`, {
          requested_by: "analyst1",
          reason: "Removed from dashboard",
        })
      ).data,
    onSuccess: (data) => {
      setNotice(`Unblocked ${data.ip}.`);
      ["blocks", "stats", "iocs", "alerts", "overview-alerts"].forEach((key) =>
        queryClient.invalidateQueries({ queryKey: [key] })
      );
    },
    onError: () => setNotice(""),
  });

  const rows = blocks.data?.items ?? [];
  const total = blocks.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / 25));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Blocks</h1>
          <p className="text-sm text-slate-400">Block / unblock history via the platform adapter</p>
        </div>
        <span className="text-sm text-slate-400">{total} actions</span>
      </div>

      {notice && <p className="rounded bg-emerald-950 px-3 py-2 text-sm text-emerald-300">{notice}</p>}
      {(blocks.error || unblock.error) && (
        <p className="rounded bg-red-950 px-3 py-2 text-sm text-red-300">{apiError(blocks.error || unblock.error)}</p>
      )}

      <Panel>
        <DataTable
          rows={rows}
          rowKey={(row) => row.id}
          empty="No block actions yet. Approve an alert to create one."
          columns={[
            { key: "ip", label: "IP" },
            { key: "action", label: "Action" },
            { key: "result", label: "Result", render: (row) => <span className={resultColors[row.result] ?? ""}>{row.result || "—"}</span> },
            { key: "approved_by", label: "Actor", render: (row) => row.approved_by || "—" },
            { key: "created_at", label: "Time", render: (row) => fmtDate(row.created_at) },
            {
              key: "unblock",
              label: "",
              render: (row) =>
                row.action === "block" && row.result === "success" ? (
                  <Button variant="secondary" disabled={unblock.isPending} onClick={() => unblock.mutate(row.ip)}>
                    Unblock
                  </Button>
                ) : null,
            },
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
