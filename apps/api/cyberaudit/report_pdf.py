"""Text and table rendering for stored reports; no image processing or network I/O."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from unicodedata import normalize

from pdfme import PDF  # type: ignore[import-untyped]

SEVERITIES = ("critical", "high", "medium", "low")
_SEVERITY_COLORS = {
    "critical": "#b42318",
    "high": "#d9480f",
    "medium": "#916000",
    "low": "#2b6cb0",
}
BRAND = "#0f766e"
MARGIN = 57


@dataclass
class ReportFinding:
    title: str
    severity: str
    status: str
    verification: str
    component: str
    description: str
    remediation: str
    imported: bool = False
    simulated: bool = False


@dataclass
class ReportData:
    title: str
    report_type: str
    status: str
    organization: str
    client: str | None
    engagement_name: str
    engagement_code: str
    engagement_mode: str
    period: str
    generated_by: str
    generated_at: datetime
    scope_targets: list[str] = field(default_factory=list)
    findings: list[ReportFinding] = field(default_factory=list)
    evidence: list[tuple[str, str]] = field(default_factory=list)
    conclusions: list[tuple[str, str]] = field(default_factory=list)
    ai_sections: list[tuple[str, str]] = field(default_factory=list)


def _literal(text: str, *, word_limit: int = 34) -> str:
    # pdfme writes the standard Helvetica font with WinAnsi bytes. Pass those
    # bytes as Latin-1 codepoints to its literal-text API, never as PDF syntax.
    text = normalize("NFC", text or "-").replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\t", "    ").replace("→", " -> ")
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", text)
    text = (text.strip() or "-").encode("cp1252", errors="backslashreplace").decode("latin-1")
    # The layout engine wraps at spaces. Also allow long hashes/paths to wrap.
    text = re.sub(
        rf"[^ \n]{{{word_limit + 1},}}",
        lambda match: "\n".join(re.findall(rf".{{1,{word_limit}}}", match.group())),
        text,
    )
    return text


def _text(
    text: str, *, size: int = 10, color: str = "#17262f", bold: bool = False, word_limit: int = 34
) -> dict[str, Any]:
    return {".": _literal(text, word_limit=word_limit), "style": {"s": size, "c": color, "b": bold}}


def render_report_pdf(data: ReportData) -> bytes:
    pdf = PDF(page_size="a4", margin=MARGIN, font_size=10, font_color="#17262f")
    # A hex string preserves the Unicode title without interpolating PDF tokens.
    title = b"\xfe\xff" + data.title.encode("utf-16-be", errors="replace")
    info = pdf.base.add(
        {"Title": b"<" + title.hex().encode("ascii") + b">", "Author": "CyberAudit"}
    )
    pdf.base.trailer["Info"] = info.id
    pdf.add_running_section(
        {
            "content": [
                _text(
                    f"CyberAudit - {data.engagement_code[:64]} - Confidencial",
                    size=8,
                    color="#555555",
                    word_limit=64,
                ),
                {".": ["Página ", {"var": "$page"}], "style": {"s": 8, "c": "#555555"}},
            ]
        },
        x=MARGIN,
        y=800,
        width=481,
        height=30,
    )

    def body(text: str) -> None:
        pdf.text(_text(text), line_height=1.35)
        pdf.page.y += 3

    def heading(text: str, *, secondary: bool = False, color: str = BRAND) -> None:
        if pdf.page.y > pdf.page.height - MARGIN - 50:
            pdf.add_page()
        pdf.page.y += 7
        pdf.text(_text(text, size=12 if secondary else 15, color=color, bold=True, word_limit=28))
        pdf.page.y += 4

    pdf.add_page()
    pdf.page.y += 72
    pdf.text(_text("CYBERAUDIT", size=14, color=BRAND, bold=True))
    pdf.page.y += 9
    pdf.text(_text(data.title, size=24, color=BRAND, bold=True, word_limit=18))
    pdf.page.y += 20
    cover = (
        ("Organização", data.organization),
        ("Cliente", data.client or "-"),
        ("Auditoria", f"{data.engagement_name} ({data.engagement_code})"),
        ("Modo", data.engagement_mode),
        ("Período", data.period),
        ("Estado do relatório", data.status),
        ("Gerado por", data.generated_by),
        ("Data", data.generated_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
    )
    pdf.table(
        [[_text(label, bold=True), _text(value)] for label, value in cover], widths=[0.28, 0.72]
    )
    pdf.add_page()

    observed = [f for f in data.findings if not f.simulated]
    simulated_count = len(data.findings) - len(observed)
    counts = {sev: sum(1 for f in observed if f.severity == sev) for sev in SEVERITIES}
    unverified = sum(1 for f in observed if f.verification != "confirmed")
    heading("1. Sumário executivo")
    if simulated_count:
        body(
            f"Registos simulados: {simulated_count}. Não contam para a distribuição "
            "de severidade nem representam vulnerabilidades observadas."
        )
    if observed:
        totals = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        body(
            f"Findings não simulados nesta auditoria: {len(observed)} ({totals}). Por confirmar: {unverified}."
        )
        pdf.table(
            [[_text("Severidade", bold=True), _text("Findings", bold=True)]]
            + [
                [_text(sev.capitalize(), color=_SEVERITY_COLORS[sev]), _text(str(counts[sev]))]
                for sev in SEVERITIES
            ],
            widths=[0.61, 0.39],
        )
    else:
        body("Não existem findings não simulados registados para esta auditoria.")
    for title_text, description in data.conclusions:
        heading(title_text, secondary=True)
        body(description)

    heading("2. Âmbito e metodologia")
    body("Âmbito autorizado:")
    for target in data.scope_targets or ["(sem alvos autorizados registados)"]:
        body(f"• {target}")
    body(
        "Metodologia: análise de dados registados na plataforma CyberAudit (avaliações seguras e restritas ao âmbito, "
        "e resultados importados de ferramentas externas). Nenhuma exploração ativa foi realizada."
    )

    heading("3. Findings")
    findings = sorted(
        data.findings,
        key=lambda f: (
            f.simulated,
            SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES),
        ),
    )
    for index, finding in enumerate(findings, 1):
        origin = " · importado de ferramenta externa" if finding.imported else ""
        label = "[SIMULADO] " if finding.simulated else ""
        verification = "não aplicável" if finding.simulated else finding.verification
        heading(
            f"{index}. [{finding.severity.upper()}] {label}{finding.title}",
            secondary=True,
            color=_SEVERITY_COLORS.get(finding.severity, BRAND),
        )
        pdf.text(
            _text(
                f"Componente: {finding.component} · Estado: {finding.status} · Verificação: {verification}{origin}",
                size=8,
                color="#555555",
            )
        )
        body(finding.description)
        if finding.remediation:
            body(f"Remediação recomendada: {finding.remediation}")

    heading("4. Evidência")
    if data.evidence:
        for title_text, detail in data.evidence:
            body(f"• {title_text} - {detail}")
    else:
        body("Não existe evidência anexada a esta auditoria.")

    if data.ai_sections:
        heading("5. Análise assistida por IA (requer revisão humana)")
        for title_text, description in data.ai_sections:
            heading(title_text, secondary=True)
            body(description)

    heading("Limitações")
    body(
        "Este relatório reflete exclusivamente os dados registados na plataforma até à data de geração. "
        "Findings importados ou não confirmados não constituem prova de exploração. "
        "A ausência de findings não implica ausência de vulnerabilidades."
    )
    buffer = BytesIO()
    pdf.output(buffer)
    return buffer.getvalue()
