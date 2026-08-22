from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Optional
from urllib.parse import urlparse


logger = logging.getLogger(__name__)


def _target_host(target_url: str) -> str:
    try:
        parsed = urlparse(target_url)
        return parsed.netloc or target_url or "unknown"
    except Exception:
        return target_url or "unknown"


@dataclass
class VerificationJob:
    finding_id: str
    vulnerability_type: str
    request: Any
    level: Optional[int] = None
    status: str = field(default="QUEUED")  # QUEUED -> RUNNING -> DONE/FAILED, surfaced in the UI (spec §5)

    @property
    def target_host(self) -> str:
        target_url = getattr(self.request, "target_url", None)
        return _target_host(target_url)


class VerificationQueue:
    """
    Bounded worker pool + per-(target, vulnerability class) serialization
    (spec §5):
      - Parallelize ACROSS vulnerability classes: SQLi + XSS + CSRF against
        the same target can run concurrently -- different verifiers,
        different attack surface, no shared tool state.
      - Serialize WITHIN a class against the same target: two SQLi findings
        on the same host run one at a time, so we don't fire multiple
        concurrent sqlmap/dalfox/wapiti processes at one target and trip
        its rate-limiting / WAF.
      - `worker_count` bounds total concurrent verifier processes overall,
        independent of how many findings are queued.
    """

    def __init__(
        self,
        worker_count: int = 4,
        per_target_limit: int = 1,
    ):
        self.queue: asyncio.Queue[Optional[VerificationJob]] = asyncio.Queue()

        self.worker_count = max(1, worker_count)

        # One lock per (target_host, vulnerability_type) pair, created lazily.
        # per_target_limit is kept as the concurrency bound *within* one such
        # pair (>1 only if a verifier is known to be safely reentrant).
        self._class_locks: Dict[tuple, asyncio.Semaphore] = {}
        self._per_target_limit = max(1, per_target_limit)

        self.workers = []
        self.running = False
        self.jobs: Dict[str, VerificationJob] = {}  # finding_id -> job, for the /queue UI

        self.handler: Optional[Callable[[VerificationJob], Awaitable[Any]]] = None

    def set_handler(self, handler):
        self.handler = handler

    def _lock_for(self, job: VerificationJob) -> asyncio.Semaphore:
        key = (job.target_host, job.vulnerability_type)
        if key not in self._class_locks:
            self._class_locks[key] = asyncio.Semaphore(self._per_target_limit)
        return self._class_locks[key]

    async def start(self):
        if self.running:
            return
        self.running = True
        self.workers = [asyncio.create_task(self._worker(i)) for i in range(self.worker_count)]

    async def stop(self):
        if not self.running:
            return
        self.running = False
        for _ in self.workers:
            await self.queue.put(None)
        await asyncio.gather(*self.workers, return_exceptions=True)
        self.workers.clear()

    async def submit(self, job: VerificationJob):
        if not self.running:
            await self.start()
        self.jobs[job.finding_id] = job
        await self.queue.put(job)

    async def join(self):
        await self.queue.join()

    def snapshot(self) -> list:
        """Current queue state for the UI (pending / in-progress / done per finding, spec §5)."""
        return [
            {
                "finding_id": j.finding_id,
                "vulnerability_type": j.vulnerability_type,
                "target_host": j.target_host,
                "status": j.status,
            }
            for j in self.jobs.values()
        ]

    async def _worker(self, worker_id: int):
        while True:
            job = await self.queue.get()

            if job is None:
                self.queue.task_done()
                break

            lock = self._lock_for(job)
            try:
                async with lock:
                    job.status = "RUNNING"
                    if self.handler:
                        await self.handler(job)
                    job.status = "DONE"
            except Exception:
                job.status = "FAILED"
                logger.exception(
                    "Verification worker %s failed for %s",
                    worker_id,
                    job.finding_id,
                )
            finally:
                self.queue.task_done()


# Process-wide singleton so /verify-all (and, later, any other bulk trigger)
# shares one bounded pool instead of each request spinning up its own.
verification_queue = VerificationQueue()
