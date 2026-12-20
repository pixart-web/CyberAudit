"""Opt-in PostgreSQL regression with a single real Dramatiq consumer."""

import asyncio
import os
from datetime import time

import pytest
from dramatiq import Worker
from dramatiq.brokers.stub import StubBroker
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from cyberaudit.adapters import AdapterRegistry, DemoAssessmentAdapter
from cyberaudit.config import get_settings
from cyberaudit.execution_schemas import JobCreate
from cyberaudit.models import EventType, JobEvent, JobStatus, RawResult, ScanJob, Scope, User
from cyberaudit.orchestrator import JobOrchestrator
from cyberaudit.policy import ScopePolicyEngine
from cyberaudit.rls import set_tenant_context


@pytest.mark.asyncio
async def test_consecutive_demo_jobs_and_timeout_on_one_postgresql_worker(monkeypatch, tmp_path):
    database_url = os.getenv("CYBERAUDIT_WORKER_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip(
            "Set CYBERAUDIT_WORKER_TEST_DATABASE_URL to a disposable migrated, seeded database"
        )
    url = make_url(database_url)
    assert url.drivername == "postgresql+asyncpg" and url.host in {"127.0.0.1", "localhost"}
    assert get_settings().database_url == database_url, "Worker must use the explicit test DB"
    assert not get_settings().database_use_null_pool, "Test the default API pool configuration"
    monkeypatch.setattr(get_settings(), "upload_dir", tmp_path)

    from cyberaudit import worker as worker_module

    adapter = DemoAssessmentAdapter()
    registry = AdapterRegistry([adapter])
    monkeypatch.setattr(worker_module, "registry", registry)
    actor = worker_module.execute_scan_job
    broker = StubBroker(middleware=[])
    broker.declare_actor(actor)
    consumer = Worker(broker, queues={actor.queue_name}, worker_threads=1)

    # Fixture setup and assertions use their own pool; only the actor accesses
    # its production session factory, across consecutive asyncio.run calls.
    inspector_engine = create_async_engine(database_url)
    inspect_session = async_sessionmaker(inspector_engine, expire_on_commit=False)
    pending: list[str] = []
    orchestrator = JobOrchestrator(ScopePolicyEngine(), registry, pending.append)
    consumer.start()
    try:
        async with inspect_session() as db:
            fixture = await db.scalar(
                select(ScanJob).where(
                    ScanJob.adapter_code == adapter.metadata().code,
                    ScanJob.status == JobStatus.COMPLETED,
                    ScanJob.worker_id == "seed-worker",
                )
            )
            assert fixture is not None, "Run the demo and job seeds on the test database"
            await set_tenant_context(db, fixture.organization_id)
            scope = await db.get(Scope, fixture.scope_id)
            user = await db.get(User, fixture.requested_by)
            assert scope is not None and user is not None
            # Retain policy evaluation with a deterministic full-day fixture window.
            scope.allowed_end_time = time.max
            await db.commit()
            for scenario, expected in (
                ("mixed", JobStatus.COMPLETED),
                ("mixed", JobStatus.COMPLETED),
                ("timeout", JobStatus.TIMED_OUT),
                ("clean", JobStatus.COMPLETED),
            ):
                job = await orchestrator.create_job(
                    db,
                    user,
                    JobCreate(
                        engagement_id=fixture.engagement_id,
                        scope_id=fixture.scope_id,
                        scan_profile_id=fixture.scan_profile_id,
                        target_type=fixture.target_type,
                        target_value=fixture.target_value,
                        technique=fixture.technique,
                        intensity=fixture.intensity,
                        configuration={
                            "scenario": scenario,
                            "duration_seconds": 10,
                            "finding_count": 3,
                        },
                    ),
                )
                assert job.status == JobStatus.QUEUED
                assert pending.pop() == job.id and not pending
                job_id = job.id
                # Publish only committed jobs. The Redis transport is replaced, not
                # the consumer, the actual actor, its database or its adapter.
                await db.commit()
                broker.enqueue(actor.message(job_id))
                await asyncio.to_thread(
                    broker.join, actor.queue_name, fail_fast=True, timeout=25000
                )
                persisted = await db.get(ScanJob, job_id, populate_existing=True)
                assert persisted is not None and persisted.worker_id
                assert (
                    persisted.status == expected
                ), f"{scenario}: expected {expected}, got {persisted.status}"
                if expected == JobStatus.TIMED_OUT:
                    assert persisted.error_code == "EXECUTION_TIMEOUT"
                    assert persisted.progress < 100
                    assert await db.scalar(
                        select(JobEvent.id).where(
                            JobEvent.job_id == job_id, JobEvent.event_type == EventType.TIMEOUT
                        )
                    )
                    assert (
                        await db.scalar(select(RawResult.id).where(RawResult.job_id == job_id))
                        is None
                    )
                else:
                    assert persisted.progress == 100
                    assert persisted.result_summary["simulated"] is True
                # Don't expire the fixture and user when releasing the read transaction.
                await db.commit()
    finally:
        await asyncio.to_thread(consumer.stop, timeout=5000)
        await inspector_engine.dispose()
