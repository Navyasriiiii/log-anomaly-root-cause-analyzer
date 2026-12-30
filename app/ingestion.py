"""Read new log lines from a local folder or AWS S3, exactly once.

For every file, events, incidents and the checkpoint are committed in ONE
transaction: a crash leaves no half-processed state, and the next run retries.

  * Resume:    the checkpoint stores a byte offset and a SHA-256 of the bytes
               before it. If they no longer match, the file was rotated.
  * Duplicate: events are unique per (stream, byte offset). The stream id comes
               from the first valid record, so renamed or copied files collide
               with their originals instead of being counted twice.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy.orm import Session, sessionmaker

from app.alerts import AlertDispatcher
from app.correlation import correlate
from app.database import (content_already_processed, get_checkpoint, insert_events,
                          save_checkpoint, session_scope)
from app.detector import DetectorConfig
from app.logging_config import get_logger
from app.parser import (MAX_LINE_LENGTH, LogRecord, ParseError, ParseStats, parse_line,
                        parse_lines)

logger = get_logger(__name__)

LOG_NAME = re.compile(r"\.(log|jsonl)(\.\d+)?$")  # app.log, app.jsonl, app.log.1
BATCH_SIZE = 1000
SPOOL_LIMIT = 8 * 1024 * 1024  # bytes of an S3 object held in memory


@dataclass(frozen=True)
class SourceFile:
    uri: str
    open: Callable[[], BinaryIO]


class LogSource(Protocol):
    name: str

    def files(self) -> list[SourceFile]: ...


class LocalSource:
    name = "local"

    def __init__(self, directory: Path) -> None:
        self.directory = directory.resolve()

    def files(self) -> list[SourceFile]:
        if not self.directory.is_dir():
            logger.warning("log_directory_missing", extra={"directory": str(self.directory)})
            return []
        found = []
        for path in sorted(self.directory.iterdir()):
            # resolve() stops a symlink from reading files outside the folder.
            target = path.resolve()
            if (LOG_NAME.search(path.name) and target.is_file()
                    and target.is_relative_to(self.directory)):
                found.append(SourceFile(f"file://{path}", lambda t=target: t.open("rb")))
        return found


class S3Source:
    name = "s3"

    def __init__(self, bucket: str, prefix: str = "", client: Any = None) -> None:
        self.bucket = bucket
        self.prefix = prefix
        self.client = client or boto3.client("s3")  # standard AWS credential chain

    def files(self) -> list[SourceFile]:
        pages = self.client.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=self.prefix)
        keys = [item["Key"] for page in pages for item in page.get("Contents", [])]
        return [
            SourceFile(f"s3://{self.bucket}/{key}", lambda k=key: self._open(k))
            for key in sorted(keys) if LOG_NAME.search(key)
        ]

    def _open(self, key: str) -> BinaryIO:
        # Spool to a temporary file: small objects stay in memory, large ones go to
        # disk, and we get a normal binary file with readline().
        spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_LIMIT)
        try:
            body = self.client.get_object(Bucket=self.bucket, Key=key)["Body"]
            with closing(body):
                shutil.copyfileobj(body, spool)
        except BaseException:
            spool.close()
            raise
        spool.seek(0)
        return spool


@dataclass
class FileResult:
    uri: str
    status: str = "ok"  # ok | unchanged | failed
    events_added: int = 0
    incidents_created: int = 0
    malformed: int = 0
    rotated: bool = False
    duplicate_content: bool = False
    error: str | None = None


@dataclass
class IngestReport:
    source: str
    files: list[FileResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "events_added": sum(f.events_added for f in self.files),
            "incidents_created": sum(f.incidents_created for f in self.files),
            "failed_files": sum(f.status == "failed" for f in self.files),
            "files": [asdict(f) for f in self.files],
        }


def _stream_id(record: LogRecord) -> str:
    return "stream:" + hashlib.sha256(repr(record).encode("utf-8")).hexdigest()


def _complete_lines(stream: BinaryIO) -> Iterator[tuple[bytes, str]]:
    """Yield (raw bytes, text) for newline-terminated lines only.

    A trailing partial line is still being written, so it is left for next time.
    Oversized lines are consumed in chunks, keeping memory use bounded.
    """
    while True:
        raw = stream.readline(MAX_LINE_LENGTH + 1)
        if raw.endswith(b"\n"):
            yield raw, raw.decode("utf-8", errors="replace")
            continue
        if len(raw) <= MAX_LINE_LENGTH:
            return  # end of file, possibly with a partial line
        chunks = [raw]
        while not chunks[-1].endswith(b"\n"):
            chunk = stream.readline(MAX_LINE_LENGTH)
            if not chunk:
                return
            chunks.append(chunk)
        yield b"".join(chunks), "x" * (MAX_LINE_LENGTH + 1)  # parser rejects it


class IngestionService:
    def __init__(self, factory: sessionmaker[Session], source: LogSource,
                 fallback: LogSource | None = None,
                 config: DetectorConfig | None = None,
                 alerts: AlertDispatcher | None = None) -> None:
        self.factory = factory
        self.source = source
        self.fallback = fallback
        self.config = config or DetectorConfig()
        self.alerts = alerts
        self._lock = threading.Lock()  # one run at a time within this process

    def _list_files(self) -> tuple[str, list[SourceFile]]:
        try:
            return self.source.name, self.source.files()
        except (BotoCoreError, ClientError):
            if self.fallback is None:
                raise
            logger.exception("source_unavailable_using_fallback",
                             extra={"source": self.source.name})
            return self.fallback.name, self.fallback.files()

    def run(self) -> IngestReport:
        """Ingest every file. One bad file never blocks the others."""
        with self._lock:
            name, files = self._list_files()
            report = IngestReport(name)
            for source_file in files:
                try:
                    result = self._ingest_file(source_file)
                except Exception as exc:  # isolation boundary; logged with traceback
                    logger.exception("file_ingest_failed", extra={"uri": source_file.uri})
                    result = FileResult(source_file.uri, "failed", error=type(exc).__name__)
                report.files.append(result)
            summary = report.to_dict()
            summary.pop("files")
            logger.info("ingest_complete", extra=summary)
        # Every file has committed by now, and the ingestion lock is released.
        if self.alerts:
            self.alerts.dispatch()
        return report

    def _ingest_file(self, source_file: SourceFile) -> FileResult:
        with session_scope(self.factory) as session:
            checkpoint = get_checkpoint(session, source_file.uri)
            offset = checkpoint.byte_offset if checkpoint else 0
            expected = checkpoint.content_hash if checkpoint else None
            result = self._consume(session, source_file, offset, expected)
            if result is None:  # the consumed prefix changed: start over
                logger.warning("rotation_detected", extra={"uri": source_file.uri})
                result = self._consume(session, source_file, 0, None)
                assert result is not None
                result.rotated = True
            return result

    def _consume(self, session: Session, source_file: SourceFile,
                 offset: int, expected_hash: str | None) -> FileResult | None:
        """Read one file from `offset`. None means the checkpoint no longer fits."""
        result = FileResult(source_file.uri)
        digest = hashlib.sha256()
        stream_id: str | None = None
        position = 0
        with closing(source_file.open()) as stream:
            lines = _complete_lines(stream)
            # 1. Re-hash what was already consumed to prove it is the same file.
            while position < offset:
                item = next(lines, None)
                if item is None:
                    return None  # file is shorter than before
                raw, text = item
                digest.update(raw)
                position += len(raw)
                if stream_id is None:
                    try:
                        stream_id = _stream_id(parse_line(text))
                    except ParseError:
                        pass
            if expected_hash and (position != offset or digest.hexdigest() != expected_hash):
                return None

            # 2. Parse and store only what is new.
            def new_lines() -> Iterator[tuple[int, str]]:
                nonlocal position
                for raw, text in lines:
                    start = position
                    position += len(raw)
                    digest.update(raw)
                    yield start, text

            stats = ParseStats()
            batch: list[dict[str, Any]] = []
            first = last = None
            for line_offset, record in parse_lines(new_lines(), stats):
                stream_id = stream_id or _stream_id(record)
                batch.append(record.to_row(stream_id, line_offset))
                first = min(first or record.timestamp, record.timestamp)
                last = max(last or record.timestamp, record.timestamp)
                if len(batch) >= BATCH_SIZE:
                    result.events_added += insert_events(session, batch)
                    batch.clear()
            result.events_added += insert_events(session, batch)

        result.malformed = stats.malformed
        if position == offset:
            result.status = "unchanged"
            return result
        content_hash = digest.hexdigest()
        result.duplicate_content = content_already_processed(session, content_hash)
        if result.events_added and first and last:
            result.incidents_created = correlate(
                session, first, last, self.config,
                queue_alerts=self.alerts is not None and self.alerts.enabled)
        save_checkpoint(session, source_file.uri, position, content_hash)
        return result