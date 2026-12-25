from __future__ import annotations

from typing import Any, Protocol


class ExportClient(Protocol):
    async def copy_message(
        self, chat_id: int, from_chat_id: int, message_id: int
    ) -> Any | None: ...

    async def send_document(
        self, chat_id: int, document: str, caption: str
    ) -> Any | None: ...


class ExportPart(Protocol):
    def __getitem__(self, key: str) -> Any: ...


async def copy_or_send_part(
    client: ExportClient, chat_id: int, part: ExportPart
) -> None:
    copy_error: Exception | None = None
    try:
        copied = await client.copy_message(
            chat_id, part["tg_chat_id"], part["tg_message_id"])
    except Exception as exc:
        copy_error = exc
        copied = None

    if copied is not None:
        return

    try:
        sent = await client.send_document(
            chat_id, part["tg_file_id"], caption=part["name"])
    except Exception as exc:
        reason = "copy failed" if copy_error else "copy returned no message"
        raise RuntimeError(f"{reason}; file-id fallback failed") from exc
    if sent is None:
        raise RuntimeError("Telegram did not confirm part delivery")
