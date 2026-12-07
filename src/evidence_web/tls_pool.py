"""Subprocess-isolated TLS-impersonating fetch pool with a clean HTTP fallback.

Modern anti-bot systems fingerprint the TLS ClientHello (JA3/JA4) before they
look at a single header. A request issued by ``httpx`` presents a Python TLS
fingerprint and is refused while a real Chrome handshake succeeds, so the honest
way to reach those hosts is to reuse Chrome's handshake. That is what
``curl_cffi`` does, and it is also the reason this module keeps the impersonating
client *out of process*:

* **Isolation.** ``curl_cffi`` links libcurl and its own TLS stack. A crash or a
  native memory fault takes down the worker process, not the agent. The pool
  detects the dead worker, restarts it, and reports the failed request instead
  of dying with it.
* **Uniform protocol.** Workers speak JSON lines on stdin/stdout: one request
  object in, one response object out. The parent never shares memory with the
  child, so a hostile response body cannot corrupt the caller's address space.
* **Clean fallback.** When ``curl_cffi`` is not installed the worker answers with
  plain ``httpx`` and reports ``backend: "httpx"`` in every response, so a caller
  can always tell which handshake it actually got. The protocol is identical, so
  nothing upstream needs to branch.

The pool never decides whether a URL is *safe* on its own. When
:attr:`TlsPoolConfig.require_public` is set (the default) the parent validates
and resolves every URL through :mod:`evidence_web.url_safety` and passes the
resolved addresses to the worker for socket-level pinning, closing the DNS
rebinding window. Setting ``require_public=False`` is an explicit opt-out for
tests and local servers and is never a silent default.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit, urlunsplit

from .url_safety import UnsafeUrlError, validate_and_resolve

DEFAULT_IMPERSONATE_PROFILE = "chrome"
DEFAULT_WORKERS = 4
MAX_WORKERS = 64
DEFAULT_TIMEOUT = 15.0
MAX_TIMEOUT = 300.0
DEFAULT_MAX_RESPONSE_BYTES = 2_000_000
MAX_MAX_RESPONSE_BYTES = 50_000_000
WORKER_GRACE_SECONDS = 5.0
WORKER_START_TIMEOUT = 10.0
MAX_RESTARTS_PER_WORKER = 3


class TlsPoolError(RuntimeError):
    """Base class for pool-level failures."""


class PoolClosedError(TlsPoolError):
    """Raised when a request is issued against a closed pool."""


class WorkerCrashedError(TlsPoolError):
    """Raised when a worker exits before answering."""


class WorkerTimeoutError(TlsPoolError):
    """Raised when a worker does not answer within the request deadline."""


@dataclass(frozen=True, slots=True)
class TlsPoolConfig:
    """Immutable pool configuration.

    ``require_public`` defaults to ``True``; a pool that fetches private
    addresses must say so explicitly, which keeps the unsafe case greppable.
    """

    workers: int = DEFAULT_WORKERS
    timeout: float = DEFAULT_TIMEOUT
    impersonate: str = DEFAULT_IMPERSONATE_PROFILE
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    require_public: bool = True
    follow_redirects: bool = False
    max_restarts: int = MAX_RESTARTS_PER_WORKER

    def __post_init__(self) -> None:
        object.__setattr__(self, "workers", max(1, min(int(self.workers), MAX_WORKERS)))
        object.__setattr__(self, "timeout", max(0.1, min(float(self.timeout), MAX_TIMEOUT)))
        object.__setattr__(
            self,
            "max_response_bytes",
            max(1024, min(int(self.max_response_bytes), MAX_MAX_RESPONSE_BYTES)),
        )
        object.__setattr__(self, "max_restarts", max(0, int(self.max_restarts)))
        if not self.impersonate:
            object.__setattr__(self, "impersonate", DEFAULT_IMPERSONATE_PROFILE)


@dataclass(frozen=True, slots=True)
class FetchResult:
    """One fetch outcome.

    ``ok`` is ``True`` only when the worker returned a complete response.
    ``backend`` names the handshake that actually served the request
    (``"curl_cffi"`` or ``"httpx"``), so a caller never has to guess.
    """

    url: str
    ok: bool
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    final_url: str = ""
    backend: str = "unknown"
    elapsed_ms: float | None = None
    truncated: bool = False
    error: str | None = None
    error_type: str | None = None
    worker_index: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "ok": self.ok,
            "status": self.status,
            "headers": dict(self.headers),
            "text": self.text,
            "final_url": self.final_url,
            "backend": self.backend,
            "elapsed_ms": self.elapsed_ms,
            "truncated": self.truncated,
            "error": self.error,
            "error_type": self.error_type,
            "worker_index": self.worker_index,
        }


@dataclass(frozen=True, slots=True)
class WorkerPing:
    """Liveness and backend report for one worker process."""

    index: int
    backend: str
    pid: int
    elapsed_ms: float


# ---------------------------------------------------------------------------
# worker side
# ---------------------------------------------------------------------------
def _detect_backend() -> str:
    try:
        import curl_cffi  # noqa: F401
    except Exception:
        return "httpx"
    return "curl_cffi"


def _pin_httpx_request(
    url: str,
    headers: dict[str, str],
    *,
    hostname: str | None,
    port: int | None,
    addresses: Sequence[str] | None,
) -> tuple[str, dict[str, str], dict[str, str] | None]:
    if not addresses or not hostname or not port:
        return url, headers, None
    parsed = urlsplit(url)
    literal = ipaddress.ip_address(str(addresses[0]).split("%", 1)[0])
    connect_host = f"[{literal}]" if literal.version == 6 else str(literal)
    default_port = 443 if parsed.scheme == "https" else 80
    netloc = connect_host if port == default_port else f"{connect_host}:{port}"
    pinned_url = urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, ""))
    out_headers = dict(headers)
    host_header = hostname if port == default_port else f"{hostname}:{port}"
    if not any(name.lower() == "host" for name in out_headers):
        out_headers["Host"] = host_header
    extensions = {"sni_hostname": hostname} if parsed.scheme == "https" else None
    return pinned_url, out_headers, extensions


def _truncate_text(text: str, max_bytes: int) -> tuple[str, bool]:
    if len(text) <= max_bytes:
        return text, False
    return text[:max_bytes], True


def _run_fetch(request: dict) -> dict:
    url = str(request["url"])
    method = str(request.get("method", "GET")).upper()
    headers = {str(k): str(v) for k, v in (request.get("headers") or {}).items()}
    timeout = float(request.get("timeout") or DEFAULT_TIMEOUT)
    follow_redirects = bool(request.get("follow_redirects", False))
    impersonate = str(request.get("impersonate") or DEFAULT_IMPERSONATE_PROFILE)
    max_bytes = int(request.get("max_bytes") or DEFAULT_MAX_RESPONSE_BYTES)
    json_body = request.get("json")
    hostname = request.get("hostname")
    port = request.get("port")
    addresses = request.get("resolved_addresses")

    started = time.monotonic()
    backend = "httpx"
    try:
        from curl_cffi import requests as curl_requests
        from curl_cffi.const import CurlOpt

        session: Any = curl_requests.Session(impersonate=impersonate)
        backend = "curl_cffi"
        try:
            if addresses and hostname and port:
                formatted = [
                    f"[{addr}]" if ":" in str(addr) else str(addr) for addr in addresses
                ]
                # curl_cffi declares ``curl_options`` as ``dict[CurlOpt, str]``, but
                # libcurl's CURLOPT_RESOLVE takes a list of "host:port:addr" entries and
                # ``setopt`` accepts it. Widen only this assignment to match the runtime.
                curl_options = cast("dict[CurlOpt, object]", session.curl_options)
                curl_options[CurlOpt.RESOLVE] = [
                    f"{hostname}:{int(port)}:{','.join(formatted)}"
                ]
            kwargs: dict[str, Any] = {
                "timeout": timeout,
                "allow_redirects": follow_redirects,
            }
            if headers:
                kwargs["headers"] = headers
            if json_body is not None:
                kwargs["json"] = json_body
            if method == "POST":
                response = session.post(url, **kwargs)
            else:
                response = session.get(url, **kwargs)
            text, truncated = _truncate_text(response.text, max_bytes)
            return {
                "status": int(response.status_code),
                "headers": {str(k): str(v) for k, v in dict(response.headers).items()},
                "text": text,
                "final_url": str(getattr(response, "url", url)),
                "backend": backend,
                "elapsed_ms": (time.monotonic() - started) * 1000.0,
                "truncated": truncated,
            }
        finally:
            try:
                session.close()
            except Exception:
                pass
    except ImportError:
        pass

    import httpx

    pinned_url, out_headers, extensions = _pin_httpx_request(
        url,
        headers,
        hostname=str(hostname) if hostname else None,
        port=int(port) if port else None,
        addresses=list(addresses) if addresses else None,
    )
    client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": follow_redirects}
    if out_headers:
        client_kwargs["headers"] = out_headers
    if json_body is not None:
        client_kwargs["json"] = json_body
    if extensions:
        client_kwargs["extensions"] = extensions
    with httpx.Client() as client:
        httpx_response = client.request(method, pinned_url, **client_kwargs)
    text, truncated = _truncate_text(httpx_response.text, max_bytes)
    return {
        "status": int(httpx_response.status_code),
        "headers": {str(k): str(v) for k, v in dict(httpx_response.headers).items()},
        "text": text,
        "final_url": str(httpx_response.url),
        "backend": backend,
        "elapsed_ms": (time.monotonic() - started) * 1000.0,
        "truncated": truncated,
    }


def worker_main() -> int:
    """Run the JSON-lines worker loop until stdin closes.

    One line in, one line out. A fetch failure is reported as
    ``{"ok": false, "error": ...}`` rather than a traceback, so a single bad
    URL never desynchronizes the stream.
    """
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(request, dict):
            continue
        request_id = request.get("id")
        op = request.get("op", "fetch")
        if op == "ping":
            response: dict[str, object] = {
                "id": request_id,
                "op": "ping",
                "ok": True,
                "backend": _detect_backend(),
                "pid": os.getpid(),
            }
        else:
            try:
                payload = _run_fetch(request)
                response = {"id": request_id, "op": "fetch", "ok": True, **payload}
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                response = {
                    "id": request_id,
                    "op": "fetch",
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                    "error_type": type(exc).__name__,
                    "backend": _detect_backend(),
                }
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# parent side
# ---------------------------------------------------------------------------
def _worker_env() -> dict[str, str]:
    env = dict(os.environ)
    package_root = str(Path(__file__).resolve().parents[1])
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = package_root + (os.pathsep + existing if existing else "")
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


class _Worker:
    """One worker process with a serialized request/response channel."""

    def __init__(self, index: int, command: Sequence[str], env: dict[str, str]) -> None:
        self.index = index
        self._command = list(command)
        self._env = env
        self._lock = threading.Lock()
        self._queue: queue.Queue[dict | None] = queue.Queue()
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._next_id = 0
        self.backend = "unknown"
        self.restarts = 0
        self._start()

    def _start(self) -> None:
        self._queue = queue.Queue()
        self._proc = subprocess.Popen(
            self._command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self._env,
        )
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        proc = self._proc
        channel = self._queue
        if proc is None or proc.stdout is None:
            channel.put(None)
            return
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(message, dict):
                    channel.put(message)
        except Exception:
            pass
        finally:
            channel.put(None)

    @property
    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _restart(self) -> None:
        self.stop()
        if self.restarts < MAX_RESTARTS_PER_WORKER:
            self.restarts += 1
            self._start()

    def request(self, payload: dict, *, timeout: float) -> dict:
        with self._lock:
            if not self.alive:
                self._start()
            self._next_id += 1
            request_id = self._next_id
            body = {**payload, "id": request_id}
            proc = self._proc
            if proc is None or proc.stdin is None:
                raise WorkerCrashedError(f"worker {self.index} has no stdin")
            try:
                proc.stdin.write(json.dumps(body) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, ValueError, OSError) as exc:
                self._restart()
                raise WorkerCrashedError(f"worker {self.index} pipe closed: {exc}") from exc
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._restart()
                    raise WorkerTimeoutError(f"worker {self.index} exceeded {timeout:.1f}s")
                try:
                    message = self._queue.get(timeout=remaining)
                except queue.Empty:
                    self._restart()
                    raise WorkerTimeoutError(f"worker {self.index} exceeded {timeout:.1f}s") from None
                if message is None:
                    self._restart()
                    raise WorkerCrashedError(f"worker {self.index} exited before answering")
                if message.get("id") != request_id:
                    continue
                return message

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        for stream in (proc.stdin,):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            if proc.stderr is not None:
                proc.stderr.close()
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass


class TlsPool:
    """A bounded pool of subprocess TLS-impersonating fetch workers."""

    def __init__(
        self,
        config: TlsPoolConfig | None = None,
        *,
        worker_command: Sequence[str] | None = None,
    ) -> None:
        self.config = config or TlsPoolConfig()
        self._command = list(worker_command) if worker_command else [
            sys.executable,
            "-m",
            "evidence_web.tls_pool",
            "--worker",
        ]
        self._env = _worker_env()
        self._closed = False
        self._workers: list[_Worker] = []
        self._cursor = 0
        self._cursor_lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = None

    def _ensure_workers(self) -> list[_Worker]:
        if not self._workers:
            self._workers = [
                _Worker(index, self._command, self._env) for index in range(self.config.workers)
            ]
        return self._workers

    def _next_worker(self) -> _Worker:
        workers = self._ensure_workers()
        with self._cursor_lock:
            worker = workers[self._cursor % len(workers)]
            self._cursor += 1
        return worker

    def ping(self, *, timeout: float | None = None) -> list[WorkerPing]:
        """Ping every worker and report the backend each one will use."""
        if self._closed:
            raise PoolClosedError("pool is closed")
        workers = self._ensure_workers()
        wait = timeout if timeout is not None else max(self.config.timeout, WORKER_START_TIMEOUT)
        reports: list[WorkerPing] = []
        for worker in workers:
            started = time.monotonic()
            message = worker.request({"op": "ping"}, timeout=wait)
            worker.backend = str(message.get("backend", "unknown"))
            reports.append(
                WorkerPing(
                    index=worker.index,
                    backend=worker.backend,
                    pid=int(message.get("pid", -1)),
                    elapsed_ms=(time.monotonic() - started) * 1000.0,
                )
            )
        return reports

    def _build_payload(
        self,
        url: str,
        *,
        method: str,
        headers: dict[str, str] | None,
        json_body: object,
        timeout: float,
        follow_redirects: bool,
    ) -> tuple[dict, str | None]:
        payload: dict[str, object] = {
            "op": "fetch",
            "url": url,
            "method": method.upper(),
            "headers": dict(headers or {}),
            "json": json_body,
            "timeout": timeout,
            "follow_redirects": follow_redirects,
            "impersonate": self.config.impersonate,
            "max_bytes": self.config.max_response_bytes,
        }
        if not self.config.require_public:
            return payload, None
        try:
            target = validate_and_resolve(url)
        except (UnsafeUrlError, OSError) as exc:
            return payload, str(exc)
        payload["hostname"] = target.hostname
        payload["port"] = target.port
        payload["resolved_addresses"] = list(target.addresses)
        return payload, None

    def _fetch_on(
        self,
        worker: _Worker,
        url: str,
        *,
        method: str,
        headers: dict[str, str] | None,
        json_body: object,
        timeout: float,
        follow_redirects: bool,
        wait: float,
    ) -> FetchResult:
        payload, refusal = self._build_payload(
            url,
            method=method,
            headers=headers,
            json_body=json_body,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
        if refusal is not None:
            return FetchResult(url=url, ok=False, error=refusal, error_type="UnsafeUrlError")
        try:
            message = worker.request(payload, timeout=wait)
        except TlsPoolError as exc:
            return FetchResult(
                url=url,
                ok=False,
                error=str(exc),
                error_type=type(exc).__name__,
                worker_index=worker.index,
            )
        if not message.get("ok"):
            return FetchResult(
                url=url,
                ok=False,
                error=str(message.get("error", "worker reported failure")),
                error_type=str(message.get("error_type", "WorkerError")),
                backend=str(message.get("backend", worker.backend)),
                worker_index=worker.index,
            )
        return FetchResult(
            url=url,
            ok=True,
            status=int(message["status"]),
            headers={str(k): str(v) for k, v in (message.get("headers") or {}).items()},
            text=str(message.get("text", "")),
            final_url=str(message.get("final_url", url)),
            backend=str(message.get("backend", worker.backend)),
            elapsed_ms=float(message["elapsed_ms"]) if message.get("elapsed_ms") else None,
            truncated=bool(message.get("truncated", False)),
            worker_index=worker.index,
        )

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        json_body: object = None,
        timeout: float | None = None,
        follow_redirects: bool | None = None,
    ) -> FetchResult:
        """Fetch one URL through the next available worker."""
        if self._closed:
            raise PoolClosedError("pool is closed")
        request_timeout = self.config.timeout if timeout is None else float(timeout)
        redirects = self.config.follow_redirects if follow_redirects is None else follow_redirects
        return self._fetch_on(
            self._next_worker(),
            url,
            method=method,
            headers=headers,
            json_body=json_body,
            timeout=request_timeout,
            follow_redirects=redirects,
            wait=request_timeout + WORKER_GRACE_SECONDS,
        )

    def fetch_many(
        self,
        urls: Sequence[str],
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> list[FetchResult]:
        """Fetch several URLs concurrently, spreading them across workers."""
        if self._closed:
            raise PoolClosedError("pool is closed")
        if not urls:
            return []
        workers = self._ensure_workers()
        request_timeout = self.config.timeout if timeout is None else float(timeout)
        wait = request_timeout + WORKER_GRACE_SECONDS
        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                max_workers=min(self.config.workers, len(urls)),
                thread_name_prefix="evidence-web-tls",
            )

        def _one(item: tuple[int, str]) -> FetchResult:
            position, url = item
            return self._fetch_on(
                workers[position % len(workers)],
                url,
                method=method,
                headers=headers,
                json_body=None,
                timeout=request_timeout,
                follow_redirects=self.config.follow_redirects,
                wait=wait,
            )

        return list(self._executor.map(_one, list(enumerate(urls))))

    def close(self) -> None:
        self._closed = True
        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None
        for worker in self._workers:
            worker.stop()
        self._workers = []

    def __enter__(self) -> TlsPool:
        return self

    def __exit__(self, *exc: object) -> Literal[False]:
        self.close()
        return False


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: ``--worker`` runs the child loop, otherwise print usage."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--worker" in args:
        return worker_main()
    sys.stderr.write("usage: python -m evidence_web.tls_pool --worker\n")
    return 2


__all__ = [
    "DEFAULT_IMPERSONATE_PROFILE",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_TIMEOUT",
    "DEFAULT_WORKERS",
    "FetchResult",
    "MAX_MAX_RESPONSE_BYTES",
    "MAX_TIMEOUT",
    "MAX_WORKERS",
    "PoolClosedError",
    "TlsPool",
    "TlsPoolConfig",
    "TlsPoolError",
    "WorkerCrashedError",
    "WorkerPing",
    "WorkerTimeoutError",
    "main",
    "worker_main",
]


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess
    raise SystemExit(main())
