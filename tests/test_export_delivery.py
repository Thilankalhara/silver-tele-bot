import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from export_delivery import copy_or_send_part


PART = {
    "tg_chat_id": -100123,
    "tg_message_id": 42,
    "tg_file_id": "file-id",
    "name": "setup.iso.part001",
}


class FakeClient:
    def __init__(self, copy_result=None, copy_error=None, send_result=object(),
                 send_error=None):
        self.copy_result = copy_result
        self.copy_error = copy_error
        self.send_result = send_result
        self.send_error = send_error
        self.copies = []
        self.documents = []

    async def copy_message(self, chat_id, from_chat_id, message_id):
        self.copies.append((chat_id, from_chat_id, message_id))
        if self.copy_error:
            raise self.copy_error
        return self.copy_result

    async def send_document(self, chat_id, document, caption):
        self.documents.append((chat_id, document, caption))
        if self.send_error:
            raise self.send_error
        return self.send_result


def test_none_from_copy_uses_file_id_fallback():
    client = FakeClient(copy_result=None)

    asyncio.run(copy_or_send_part(client, 123, PART))

    assert client.documents == [(123, "file-id", "setup.iso.part001")]


def test_copy_exception_uses_file_id_fallback():
    client = FakeClient(copy_error=RuntimeError("copy failed"))

    asyncio.run(copy_or_send_part(client, 123, PART))

    assert len(client.documents) == 1


def test_successful_copy_does_not_send_duplicate_document():
    client = FakeClient(copy_result=object())

    asyncio.run(copy_or_send_part(client, 123, PART))

    assert client.documents == []


def test_failed_fallback_is_reported():
    client = FakeClient(copy_result=None, send_error=RuntimeError("send failed"))

    try:
        asyncio.run(copy_or_send_part(client, 123, PART))
        raise AssertionError("Expected failed part delivery to be reported")
    except RuntimeError as exc:
        assert "file-id fallback failed" in str(exc)
