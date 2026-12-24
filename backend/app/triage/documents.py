import asyncio
import sys
from contextlib import suppress
from pathlib import Path

from fastapi import HTTPException, Request

_slots = asyncio.Semaphore(2)


async def parse_document(request: Request, suffix: str) -> str:
    if suffix not in {"pdf", "docx", "json", "txt"}:
        raise HTTPException(415, "Upload a PDF, DOCX, TXT or JSON file.")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 4_000_000:
            raise HTTPException(413, "File exceeds 4 MB.")
        data.extend(chunk)
    return await parse_bytes(bytes(data), suffix)


async def exchange(worker: asyncio.subprocess.Process, data: bytes) -> bytes:
    # Read at most 50,000 UTF-8 characters even if the child misbehaves.
    assert worker.stdin and worker.stdout
    writer = worker.stdin

    async def send() -> None:
        with suppress(BrokenPipeError, ConnectionResetError):
            writer.write(data)
            await writer.drain()
        writer.close()

    sender = asyncio.create_task(send())
    try:
        try:
            await worker.stdout.readexactly(200_001)
        except asyncio.IncompleteReadError as exc:
            await worker.wait()
            return exc.partial
        raise HTTPException(422, "Document exceeds the text limit.")
    finally:
        sender.cancel()
        with suppress(asyncio.CancelledError):
            await sender


async def parse_bytes(data: bytes, suffix: str) -> str:
    if len(data) > 4_000_000:
        raise HTTPException(413, "File exceeds 4 MB.")
    async with _slots:
        worker = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            str(Path(__file__).with_name("document_worker.py")),
            suffix,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env={},
            close_fds=True,
            cwd=Path(sys.executable).parent,
        )
        try:
            async with asyncio.timeout(10):
                output = await exchange(worker, data)
        except TimeoutError:
            raise HTTPException(422, "Document exceeded the parsing time limit.") from None
        finally:
            if worker.returncode is None:
                with suppress(ProcessLookupError):
                    worker.kill()
                await worker.communicate()
    if worker.returncode == 78:
        raise HTTPException(
            503, "Document isolation unavailable. Use the Linux container or paste reviewed text."
        )
    if worker.returncode:
        raise HTTPException(
            422,
            "Unreadable, encrypted, empty or oversized document. "
            "Use text-based documents up to 50,000 characters.",
        )
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(422, "Invalid parser output.") from None
    if not text.strip() or len(text) > 50_000 or "\x00" in text:
        raise HTTPException(422, "Invalid or oversized extracted text.")
    return text
