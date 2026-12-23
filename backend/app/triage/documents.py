import asyncio
import sys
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


async def parse_bytes(data: bytes, suffix: str) -> str:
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
        )
        try:
            async with asyncio.timeout(10):
                output, _ = await worker.communicate(bytes(data))
        except TimeoutError:
            raise HTTPException(422, "Document exceeded the parsing time limit.") from None
        finally:
            if worker.returncode is None:
                worker.kill()
                await worker.wait()
    if worker.returncode:
        raise HTTPException(
            422,
            "Unreadable, encrypted, empty or oversized document. "
            "Use text-based documents up to 50,000 characters.",
        )
    return output.decode("utf-8")
