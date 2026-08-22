import time
import json
import re
import asyncio
import logging
from typing import Dict, Any, List, Optional, AsyncGenerator

logger = logging.getLogger(__name__)

# Patterns for secret redaction
SENSITIVE_KEYS = re.compile(r"^(authorization|bearer|cookie|set-cookie|password|passwd|secret|api_key|token|jwt|session)", re.IGNORECASE)
SENSITIVE_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*", re.IGNORECASE)
SENSITIVE_COOKIE_VAL = re.compile(r"((?:session|auth|token|jwt|id|key)=)[^;\s]+", re.IGNORECASE)

def sanitize_data(data: Any) -> Any:
    """
    Recursively redacts sensitive values (tokens, passwords, cookies, authorization headers)
    for DISPLAY in the Live Verification Console. Internal request processing remains unaffected.
    """
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if SENSITIVE_KEYS.search(str(k)):
                if isinstance(v, str) and v.lower().startswith("bearer "):
                    sanitized[k] = "Bearer [REDACTED]"
                else:
                    sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_data(v)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_data(item) for item in data]
    elif isinstance(data, str):
        # Redact bearer token strings in raw headers or bodies
        data = SENSITIVE_BEARER.sub(r"\1[REDACTED]", data)
        # Redact sensitive cookie strings
        data = SENSITIVE_COOKIE_VAL.sub(r"\1[REDACTED]", data)
        return data
    return data

class LiveConsoleManager:
    """
    Singleton event broadcaster for Live Verification Console SSE streaming.
    Maintains per-finding event buffers and active SSE client queues.
    """
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(LiveConsoleManager, cls).__new__(cls)
            cls._instance._buffers = {}  # finding_id -> List[dict]
            cls._instance._subscribers = {}  # finding_id -> List[asyncio.Queue]
        return cls._instance

    def publish_event(
        self,
        finding_id: str,
        tool: str,
        level: str = "INFO",
        stage: str = "INFO",
        message: str = "",
        request_info: Optional[Dict[str, Any]] = None,
        response_info: Optional[Dict[str, Any]] = None,
        payload: Optional[str] = None,
        verdict: Optional[str] = None
    ):
        """
        Publishes a live verification event to all active SSE subscribers for finding_id.
        Automatically redacts secrets before buffering and broadcasting.
        """
        if not finding_id:
            return

        now_str = time.strftime("%H:%M:%S")
        sanitized_msg = sanitize_data(message)
        sanitized_req = sanitize_data(request_info) if request_info else None
        sanitized_resp = sanitize_data(response_info) if response_info else None
        sanitized_payload = sanitize_data(payload) if payload else None

        event = {
            "timestamp": now_str,
            "finding_id": finding_id,
            "tool": tool,
            "level": level.upper(),
            "stage": stage.upper(),
            "message": sanitized_msg,
            "request": sanitized_req,
            "response": sanitized_resp,
            "payload": sanitized_payload,
            "verdict": verdict
        }

        # Store in finding history buffer (limit 500 events per finding)
        if finding_id not in self._buffers:
            self._buffers[finding_id] = []
        self._buffers[finding_id].append(event)
        if len(self._buffers[finding_id]) > 500:
            self._buffers[finding_id].pop(0)

        # Notify active SSE subscribers
        sub_list = self._subscribers.get(finding_id, [])
        for q in list(sub_list):
            try:
                q.put_nowait(event)
            except Exception as e:
                logger.debug(f"Failed to queue event for subscriber: {e}")

    def get_history(self, finding_id: str) -> List[Dict[str, Any]]:
        """Returns buffered events for a finding."""
        return self._buffers.get(finding_id, [])

    async def subscribe(self, finding_id: str) -> AsyncGenerator[Dict[str, Any], None]:
        """
        Async generator yielding SSE events for finding_id.
        Replays past buffered events first, then streams new events live.
        """
        q = asyncio.Queue()
        if finding_id not in self._subscribers:
            self._subscribers[finding_id] = []
        self._subscribers[finding_id].append(q)

        try:
            # Yield historical events first
            history = self.get_history(finding_id)
            for event in history:
                yield event

            # Stream live events as they arrive
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=30.0)
                    yield event
                    if event.get("stage") == "COMPLETED" or event.get("verdict"):
                        # Keep connection open briefly after completion
                        await asyncio.sleep(0.5)
                except asyncio.TimeoutError:
                    # Ping / keep-alive heartbeat
                    yield {"timestamp": time.strftime("%H:%M:%S"), "finding_id": finding_id, "tool": "SYSTEM", "level": "PING", "stage": "PING", "message": "keepalive"}
        finally:
            if finding_id in self._subscribers and q in self._subscribers[finding_id]:
                self._subscribers[finding_id].remove(q)

# Global helper instance
live_console_manager = LiveConsoleManager()


def stream_subprocess_sync(
    cmd: list,
    finding_id: str,
    tool: str,
    timeout: Optional[float] = None,
    flush_interval: float = 0.3,
    stage: str = "TOOL_OUTPUT",
    env: Optional[dict] = None,
) -> Dict[str, Any]:
    """
    Runs `cmd` via subprocess.Popen, reading stdout/stderr line-by-line as
    the process produces it (not captured-and-returned like subprocess.run)
    and pushing each buffered batch to live_console_manager -- the sync
    equivalent of spec §6's `stream_subprocess`. Kept synchronous (blocking
    the calling thread, not the event loop) because dalfox/wapiti/sqlmap
    adapters and verifiers are called via asyncio.to_thread from the
    verification queue worker, not directly on the event loop -- see
    routes_verification.py's `_run_one_queued_verification`.

    Buffers and flushes every `flush_interval` seconds (default ~300ms per
    spec §6) instead of per-line, so chatty tools (sqlmap at high
    level/risk) don't choke the UI with a flood of individual SSE events.

    Returns:
        {
            "stdout": full captured stdout text,
            "stderr": full captured stderr text,
            "returncode": int or None,
            "raw_log": full sanitized combined log text (persisted as
                       VerificationResultModel.raw_tool_log -- the permanent
                       audit trail, not just a live spectacle, per spec §6),
            "timed_out": bool,
        }
    """
    import subprocess
    import threading

    stdout_lines: list = []
    stderr_lines: list = []
    combined_lines: list = []
    lock = threading.Lock()
    pending: list = []
    stop_flush = threading.Event()

    def _flush():
        with lock:
            if not pending:
                return
            batch = "\n".join(pending)
            pending.clear()
        live_console_manager.publish_event(
            finding_id=finding_id,
            tool=tool,
            level="INFO",
            stage=stage,
            message=batch,
        )

    def _flush_loop():
        while not stop_flush.wait(flush_interval):
            _flush()
        _flush()  # final drain

    def _reader(pipe, sink):
        for raw_line in iter(pipe.readline, ""):
            line = raw_line.rstrip("\n")
            if not line:
                continue
            sanitized = sanitize_data(line)
            sink.append(sanitized)
            with lock:
                combined_lines.append(sanitized)
                pending.append(sanitized)
        pipe.close()

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="ignore", bufsize=1, env=env,
    )

    flush_thread = threading.Thread(target=_flush_loop, daemon=True)
    flush_thread.start()

    out_thread = threading.Thread(target=_reader, args=(proc.stdout, stdout_lines), daemon=True)
    err_thread = threading.Thread(target=_reader, args=(proc.stderr, stderr_lines), daemon=True)
    out_thread.start()
    err_thread.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()

    out_thread.join(timeout=5)
    err_thread.join(timeout=5)
    stop_flush.set()
    flush_thread.join(timeout=flush_interval + 1)

    return {
        "stdout": "\n".join(stdout_lines),
        "stderr": "\n".join(stderr_lines),
        "returncode": proc.returncode,
        "raw_log": "\n".join(combined_lines),
        "timed_out": timed_out,
    }
