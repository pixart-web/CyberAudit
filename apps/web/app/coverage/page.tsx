"use client";

import { Card, EmptyState, ErrorState, LoadingState } from "@cyberaudit/ui";
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { Shell } from "@/components/shell";
import { api } from "@/lib/api";

type CoverageRow = {
  id: string;
  asset_id: string;
  assessment_category: string;
  coverage_score: number;
  status: string;
  blocked_reason: string | null;
};

type CoverageSummary = {
  overall: number;
  by_category: Record<string, number>;
  stale: number;
  blocked: number;
};

const percentage = new Intl.NumberFormat("pt-PT", {
  style: "percent",
  maximumFractionDigits: 2,
});

export default function CoveragePage() {
  const rows = useQuery({
    queryKey: ["assessment-coverage"],
    queryFn: () => api<{ items: CoverageRow[] }>("/assessment-coverage"),
  });
  const summary = useQuery({
    queryKey: ["assessment-coverage", "summary"],
    queryFn: () => api<CoverageSummary>("/assessment-coverage/summary"),
  });

  return (
    <Shell title="Cobertura de avaliações">
      <Card className="space-y-4 p-5">
        {rows.isError || summary.isError ? (
          <ErrorState title="Não foi possível carregar a cobertura." />
        ) : !rows.data || !summary.data ? (
          <LoadingState />
        ) : rows.data.items.length === 0 ? (
          <EmptyState title="Ainda não há registos de cobertura." />
        ) : (
          <>
            <p className="text-sm text-muted">
              A cobertura é calculada a partir das avaliações registadas e não comprova a ausência de riscos.
            </p>
            <dl className="grid gap-3 sm:grid-cols-3">
              <div><dt>Cobertura global</dt><dd>{percentage.format(summary.data.overall / 100)}</dd></div>
              <div><dt>Fora de prazo</dt><dd>{summary.data.stale}</dd></div>
              <div><dt>Bloqueadas</dt><dd>{summary.data.blocked}</dd></div>
            </dl>
            <h2 className="font-semibold">Por categoria</h2>
            <ul className="space-y-1 text-sm">
              {Object.entries(summary.data.by_category).map(([category, score]) => (
                <li key={category}>{category}: {percentage.format(score / 100)}</li>
              ))}
            </ul>
            <h2 className="font-semibold">Registos por ativo</h2>
            <ul className="divide-y divide-border">
              {rows.data.items.map((row) => (
                <li key={row.id} className="space-y-1 py-3 text-sm">
                  <p>{row.assessment_category} · {row.status} · {percentage.format(row.coverage_score / 100)}</p>
                  <Link className="underline" href={`/assets/${encodeURIComponent(row.asset_id)}`}>
                    Ativo {row.asset_id}
                  </Link>
                  {row.blocked_reason && <p className="text-muted">{row.blocked_reason}</p>}
                </li>
              ))}
            </ul>
          </>
        )}
      </Card>
    </Shell>
  );
}
