"use client";

import {
  Badge,
  Card,
  EmptyState,
  ErrorState,
  LoadingState,
} from "@cyberaudit/ui";
import { useMutation, useQuery } from "@tanstack/react-query";
import { BrainCircuit } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { Shell } from "@/components/shell";
import { api } from "@/lib/api";

type Finding = {
  id: string;
  title: string;
  category: string;
  technical_severity: string;
  source_adapter: string;
  simulated: boolean;
  imported: boolean;
};
type Page<T> = { items: T[]; total: number };
type AgentAnswer = {
  response: string;
  citations: { source_id: string }[];
  confidence: number;
  limitations: string[];
};
const labels = {
  observed: "Registado na plataforma",
  imported: "Importado (não verificado)",
  simulated: "Simulado",
} as const;
type Origin = keyof typeof labels;
function origin(item: Finding): Origin {
  // Older demo seeds did not set the flag; the fixed demo adapter identifies
  // those records without relying on title text.
  if (item.simulated || item.source_adapter === "cyberaudit.demo_assessment") {
    return "simulated";
  }
  return item.imported ? "imported" : "observed";
}

export default function Reports() {
  const findings = useQuery({
    queryKey: ["report-findings"],
    queryFn: () => api<Page<Finding>>("/findings?page_size=100"),
  });
  const [filter, setFilter] = useState<Origin | "all">("all");
  const items = findings.isSuccess ? findings.data.items : [];
  const selected = items.filter(
    (item) => filter === "all" || origin(item) === filter,
  );
  const sources = selected.filter((item) => origin(item) === "observed");
  const high = sources.filter(({ technical_severity }) =>
    ["high", "critical"].includes(technical_severity),
  ).length;
  const draftSummary = useMutation({
    mutationFn: (sourceIds: string[]) =>
      api<AgentAnswer>("/agents/report_agent/ask", {
        method: "POST",
        body: JSON.stringify({
          question:
            "Redige um sumário executivo estritamente a partir das fontes selecionadas.",
          source_ids: sourceIds,
        }),
      }),
  });

  return (
    <Shell title="Relatório de Avaliação Segura">
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="space-y-4 p-5 lg:col-span-2">
          <h2 className="text-lg font-semibold">Resultados por proveniência</h2>
          {findings.isLoading && <LoadingState />}
          {findings.isError && (
            <ErrorState title="Não foi possível carregar os findings." />
          )}
          {findings.isSuccess && (
            <>
              <label className="block text-sm">
                Proveniência
                <select
                  className="field field-compact ml-2"
                  value={filter}
                  disabled={draftSummary.isPending}
                  onChange={(event) => {
                    draftSummary.reset();
                    setFilter(event.target.value as Origin | "all");
                  }}
                >
                  <option value="all">Todas</option>
                  {Object.entries(labels).map(([key, label]) => (
                    <option key={key} value={key}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
              <p className="text-sm text-muted" role="status">
                {selected.length} visíveis de {items.length} carregados (
                {findings.data.total} no total). O filtro aplica-se apenas aos
                resultados carregados.
              </p>
              {!selected.length && (
                <EmptyState title="Sem findings para esta seleção." />
              )}
              <ul className="divide-y divide-border">
                {selected.map((item) => (
                  <li
                    key={item.id}
                    className="flex flex-wrap items-center gap-2 py-2 text-sm"
                  >
                    <Link
                      href={`/findings/${encodeURIComponent(item.id)}`}
                      className="hover:underline"
                    >
                      {item.title}
                    </Link>
                    <Badge
                      tone={
                        origin(item) === "simulated"
                          ? "info"
                          : origin(item) === "imported"
                            ? "warning"
                            : "neutral"
                      }
                    >
                      {labels[origin(item)]}
                    </Badge>
                    <span className="ml-auto text-muted">
                      {item.category} · {item.technical_severity}
                    </span>
                  </li>
                ))}
              </ul>
              <button
                className="inline-flex items-center gap-2 rounded border border-border px-3 py-2 text-sm disabled:opacity-50"
                type="button"
                disabled={!sources.length || draftSummary.isPending}
                onClick={() =>
                  draftSummary.mutate(sources.map((item) => item.id))
                }
              >
                <BrainCircuit size={16} aria-hidden="true" />
                {draftSummary.isPending
                  ? "A redigir…"
                  : "Draft Executive Summary"}
              </button>
              <p className="text-xs text-muted">
                O assistente recebe apenas identificadores de findings
                registados na plataforma que estão visíveis.
              </p>
              {draftSummary.isError && (
                <ErrorState title="Não foi possível redigir o sumário." />
              )}
              {draftSummary.data && (
                <div className="space-y-2 rounded border border-border p-3 text-sm">
                  <h3 className="font-semibold">Rascunho do assistente</h3>
                  <p>{draftSummary.data.response}</p>
                  <p className="text-xs text-muted">
                    Fontes:{" "}
                    {draftSummary.data.citations
                      .map((c) => c.source_id)
                      .join(", ") || "Nenhuma indicada"}
                  </p>
                  <p className="text-xs text-muted">
                    Confiança indicada:{" "}
                    {(draftSummary.data.confidence * 100).toFixed(0)}%
                  </p>
                  {draftSummary.data.limitations.map((limitation, index) => (
                    <p key={index} className="text-xs text-muted">
                      {limitation}
                    </p>
                  ))}
                </div>
              )}
            </>
          )}
        </Card>
        <Card className="self-start space-y-3 p-5">
          <h2 className="font-semibold">Resumo local · sem IA</h2>
          {findings.isSuccess ? (
            <>
              <dl className="space-y-2 text-sm">
                {Object.entries(labels).map(([key, label]) => (
                  <div className="flex justify-between gap-2" key={key}>
                    <dt>{label}</dt>
                    <dd>
                      {selected.filter((item) => origin(item) === key).length}
                    </dd>
                  </div>
                ))}
              </dl>
              <p className="text-sm text-muted">
                {high} de severidade alta/crítica entre os registados na
                plataforma. A origem não comprova validação independente.
              </p>
            </>
          ) : (
            <p className="text-sm text-muted">
              Resumo indisponível sem os resultados da API.
            </p>
          )}
        </Card>
      </div>
    </Shell>
  );
}
