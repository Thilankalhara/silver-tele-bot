import asyncio
from dataclasses import dataclass
from typing import Any


@dataclass
class DownloadJob:
    url: str
    status_message: Any
    requester_id: int
    format_selector: str | None = None
    output_name: str | None = None


def remove_queued_jobs(
    queue: asyncio.Queue[DownloadJob], requester_id: int | None = None
) -> list[DownloadJob]:
    cancelled = []
    retained = []

    while True:
        try:
            job = queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        queue.task_done()
        if requester_id is None or job.requester_id == requester_id:
            cancelled.append(job)
        else:
            retained.append(job)

    for job in retained:
        queue.put_nowait(job)
    return cancelled
