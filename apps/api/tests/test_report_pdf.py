"""Professional PDF export: real data only, tenant-isolated, audited."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import httpx
import pytest
from pypdf import PdfReader
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cyberaudit.admin_api import ensure_rbac
from cyberaudit.db import get_db
from cyberaudit.engagement_models import Report, ReportSection
from cyberaudit.main import app
from cyberaudit.models import (
    AuditLog,
    Client,
    Criticality,
    Engagement,
    EngagementMode,
    Finding,
    Organization,
    Role,
    User,
)
from cyberaudit.report_pdf import ReportData, ReportFinding, render_report_pdf
from cyberaudit.security import current_user


@pytest.fixture
def report_data() -> ReportData:
    return ReportData(
        title="Executive Summary — Northstar",
        report_type="executive_summary",
        status="draft",
        organization="Pixart",
        client="Northstar Industries",
        engagement_name="Enterprise Assessment",
        engagement_code="NORTH-1",
        engagement_mode="client",
        period="2026-10-01 → 2026-11-01",
        generated_by="Tiago",
        generated_at=datetime(2026, 10, 8, tzinfo=timezone.utc),
        scope_targets=["cidr: 10.20.0.0/24"],
        findings=[
            ReportFinding(
                "Exposed admin interface",
                "high",
                "open",
                "unverified",
                "core-fw-01",
                "Reachable from user VLAN",
                "Restrict access",
                imported=True,
            ),
            ReportFinding(
                "Synthetic critical finding",
                "critical",
                "open",
                "confirmed",
                "demo-fixture",
                "Training data only",
                "",
                simulated=True,
            ),
        ],
        ai_sections=[("Resumo", "Texto gerado")],
    )


def _read_pdf(pdf: bytes) -> PdfReader:
    assert pdf.startswith(b"%PDF-")
    return PdfReader(BytesIO(pdf), strict=True)


def _extract_text(pdf: bytes) -> str:
    return " ".join(" ".join(page.extract_text().split()) for page in _read_pdf(pdf).pages)


def test_renderer_distinguishes_simulations_from_recorded_findings(
    tmp_path: Path, report_data: ReportData
):
    pdf = render_report_pdf(report_data)
    (tmp_path / "mixed-report.pdf").write_bytes(pdf)
    report = _read_pdf(pdf)
    assert report.metadata and report.metadata.title == report_data.title
    contents = _extract_text(pdf)
    for needle in (
        "Northstar Industries",
        "Exposed admin interface",
        "10.20.0.0/24",
        "requer revisão humana",
        "Âmbito e metodologia",
        "Página 1",
        "Página 2",
    ):
        assert needle in contents
    assert "unverified" in contents
    assert "1 high" in contents
    assert "1 critical" not in contents
    assert "[SIMULADO] Synthetic critical finding" in contents
    assert "Registos simulados" in contents
    assert contents.index("Exposed admin interface") < contents.index("Synthetic critical finding")
    assert "confirmed" not in contents

    report_data.findings = [f for f in report_data.findings if f.simulated]
    simulated_only = _extract_text(render_report_pdf(report_data))
    assert "[SIMULADO] Synthetic critical finding" in simulated_only
    assert "1 critical" not in simulated_only
    assert "Severidade" not in simulated_only


def test_renderer_paginates_long_evidence_and_keeps_details_literal(
    tmp_path: Path, report_data: ReportData
):
    literal = r"Evidência (ficheiro) C:\audit\logs <b>sem formatação</b>"
    report_data.evidence = [
        ("Hash", "A" * 120),
        ("Notas", literal + "\n" + "Linha de teste\n" * 100 + "Fim da evidência"),
    ]
    pdf = render_report_pdf(report_data)
    (tmp_path / "long-report.pdf").write_bytes(pdf)
    reader = _read_pdf(pdf)
    assert len(reader.pages) >= 3
    for index, page in enumerate(reader.pages, 1):
        assert f"Página {index}" in page.extract_text()
        assert not page.get("/Annots")
    text = _extract_text(pdf)
    assert literal in text
    assert "A" * 120 in text.replace(" ", "")
    assert text.count("Linha de teste") == 100
    assert "Fim da evidência" in text


async def _tenant(db: AsyncSession, slug: str, *, source_adapter: str = "manual"):
    org = Organization(name=f"Org {slug}", slug=slug)
    db.add(org)
    await db.flush()
    role = await db.scalar(select(Role).where(Role.name == "Administrator"))
    user = User(
        organization_id=org.id,
        name=f"U {slug}",
        email=f"u@{slug}.example.com",
        password_hash="not-a-real-hash",  # noqa: S106
        roles=[role],
    )
    client = Client(organization_id=org.id, name=f"Client {slug}")
    db.add_all([user, client])
    await db.flush()
    eng = Engagement(
        organization_id=org.id,
        client_id=client.id,
        name="E",
        code=f"E-{slug}",
        mode=EngagementMode.CLIENT,
        owner_id=user.id,
    )
    db.add(eng)
    await db.flush()
    db.add(
        Finding(
            organization_id=org.id,
            engagement_id=eng.id,
            job_id="j",
            title="Secret finding " + slug,
            description="d",
            category="c",
            technical_severity=Criticality.HIGH,
            confidence="high",
            affected_component="x",
            technical_impact="t",
            business_impact="b",
            remediation_summary="fix",
            validation_steps=[],
            source_adapter=source_adapter,
            fingerprint=f"fp-{slug}",
        )
    )
    report = Report(
        organization_id=org.id, engagement_id=eng.id, title=f"Report {slug}", generated_by=user.id
    )
    db.add(report)
    await db.flush()
    db.add(
        ReportSection(
            report_id=report.id, position=0, heading="h", content_type="finding", body="b"
        )
    )
    await db.commit()
    return user, report


@pytest.mark.asyncio
async def test_export_endpoint_is_tenant_isolated_and_audited(db: AsyncSession):
    await ensure_rbac(db)
    await db.commit()
    user_a, report_a = await _tenant(db, "a", source_adapter="cyberaudit.demo_assessment")
    _, report_b = await _tenant(db, "b")

    async def override_db() -> AsyncIterator[AsyncSession]:
        yield db

    async def override_user() -> User:
        return await db.get(User, user_a.id, populate_existing=True)  # type: ignore[return-value]

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[current_user] = override_user
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as c:
            ok = await c.get(f"/api/v1/reports/{report_a.id}/export.pdf")
            foreign = await c.get(f"/api/v1/reports/{report_b.id}/export.pdf")
    finally:
        app.dependency_overrides.clear()
    assert ok.status_code == 200, ok.text
    assert ok.headers["content-type"] == "application/pdf" and ok.content.startswith(b"%PDF")
    assert ok.headers["cache-control"] == "no-store"
    content = _extract_text(ok.content)
    assert "[SIMULADO] Secret finding a" in content
    assert "Severidade" not in content
    assert "Secret finding b" not in content
    assert foreign.status_code == 404
    assert "report.exported" in {a for (a,) in (await db.execute(select(AuditLog.action))).all()}
