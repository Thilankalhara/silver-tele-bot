import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from job_queue import DownloadJob, remove_queued_jobs


def test_remove_requester_jobs_preserves_other_jobs_and_queue_accounting():
    async def exercise():
        queue = asyncio.Queue()
        jobs = [
            DownloadJob("https://example.com/a", "a", 10),
            DownloadJob("https://example.com/b", "b", 20),
            DownloadJob("https://example.com/c", "c", 10),
        ]
        for job in jobs:
            await queue.put(job)

        cancelled = remove_queued_jobs(queue, 10)

        assert [job.status_message for job in cancelled] == ["a", "c"]
        remaining = [queue.get_nowait()]
        queue.task_done()
        assert [job.status_message for job in remaining] == ["b"]
        await queue.join()

    asyncio.run(exercise())


def test_remove_all_queued_jobs():
    async def exercise():
        queue = asyncio.Queue()
        jobs = [
            DownloadJob("https://example.com/a", "a", 10),
            DownloadJob("https://example.com/b", "b", 20),
        ]
        for job in jobs:
            await queue.put(job)

        cancelled = remove_queued_jobs(queue)

        assert [job.status_message for job in cancelled] == ["a", "b"]
        await queue.join()

    asyncio.run(exercise())
