"""Host-only adapter for one explicitly approved read-only HTTPS operation.

No URLs, headers, SQL, verbs, credentials or operation names from voice input.
The application supplies a fixed route and a read-scoped credential callback
at startup. No network activity occurs on import or construction.
"""
import http.client
import json
import re
import ssl
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

if __package__:
    from .agent_cli_voice import VoiceReadError, parse_voice_json, validate_answer_spec, withheld
else:
    from agent_cli_voice import VoiceReadError, parse_voice_json, validate_answer_spec, withheld


class CallBudget:
    """Local pacing only. Share one instance across all readers for a credential."""

    def __init__(self, limit=10, window_seconds=60, *, clock=time.monotonic):
        if any(type(v) is not int or not 1 <= v <= 86400 for v in (limit, window_seconds)):
            raise ValueError("Invalid call budget")
        self._clock, self._limit, self._window = clock, limit, window_seconds
        self._lock, self._charges = threading.Lock(), deque()
        self._blocked_until = 0

    def charge(self):
        with self._lock:
            now = self._clock()
            while self._charges and self._charges[0] <= now - self._window:
                self._charges.popleft()
            if now < self._blocked_until or len(self._charges) >= self._limit:
                return False
            self._charges.append(now)
            return True

    def pause(self, seconds):
        with self._lock:
            self._blocked_until = max(self._blocked_until, self._clock() + seconds)


class QuantityReader:
    """A single authenticated scope and persistent TLS connection.

    The only request is a fixed, server-enforced read expressed as a JSON POST.
    Never expose this constructor or its credential callback to the agent.
    """

    def __init__(self, *, host, route, command, site, screen, argument, credential,
                 budget, max_bytes=4 * 1024 * 1024):
        if (not isinstance(host, str) or len(host) > 253 or "." not in host
                or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                           for label in host.split("."))):
            raise ValueError("Expected a fixed TLS hostname")
        if not isinstance(route, str) or len(route) > 512 or not re.fullmatch(r"(/[A-Za-z0-9_-]+)+", route):
            raise ValueError("Expected a fixed path")
        if not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v)
                   for v in (command, site, screen, argument)):
            raise ValueError("Invalid query configuration")
        if command not in ("inventory", "stock", "item"):
            raise ValueError("Only read-only quantity queries are supported")
        if not callable(credential) or not isinstance(budget, CallBudget):
            raise ValueError("Supply a credential callback and shared call budget")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 4 * 1024 * 1024:
            raise ValueError("Invalid response limit")
        self._host, self._route = host, route
        self._scope = dict(site=site, command=command, screen=screen)
        self._arg, self._credential = argument, credential
        self._context = ssl.create_default_context()
        self._conn, self._budget, self._max_bytes = None, budget, max_bytes
        self._lock = threading.Lock()
        self._closed = False
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="voice-read")

    def _drop(self):
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def close(self):
        self._closed = True
        self._pool.shutdown(wait=True, cancel_futures=True)
        self._drop()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read(self, turn, spec):
        spec = validate_answer_spec(spec)
        if any(spec[k] != v for k, v in self._scope.items()):
            return withheld("wrong_scope")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", spec["id"]):
            return withheld("wrong_scope")
        payload = {"site": spec["site"], "cmd": spec["command"], "args": {self._arg: spec["id"]}}
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if self._closed or not self._lock.acquire(blocking=False):
            return withheld("unavailable")

        # A timeout releases the caller, never the worker's connection lock.
        # A blocked resolver or socket must finish before the next read.
        submitted = False

        def fetch_row(ms, current):
            nonlocal submitted
            deadline = time.monotonic() + ms / 1000
            def worker():
                try:
                    return self._fetch(body, deadline, current)
                finally:
                    self._lock.release()
            future = self._pool.submit(worker)
            submitted = True
            return future.result(timeout=max(0, deadline - time.monotonic()))

        try:
            return turn.query(spec, fetch_row)
        finally:
            if not submitted:
                self._lock.release()

    def _fetch(self, body, deadline, current):
        def remaining():
            left = deadline - time.monotonic()
            if left <= 0 or self._closed or not current():
                raise TimeoutError()
            return left

        def retime(conn):
            conn.timeout = remaining()
            if conn.sock is not None:
                conn.sock.settimeout(conn.timeout)

        remaining()
        token = self._credential()
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,2048}={0,2}", token):
            raise ValueError("Unavailable credential")
        remaining()
        if not self._budget.charge():
            raise VoiceReadError("rate_limited")
        try:
            if self._conn is None:
                self._conn = http.client.HTTPSConnection(self._host, 443, timeout=remaining(), context=self._context)
            conn = self._conn
            # Establish or reuse a verified TLS session, with no automatic retry.
            if conn.sock is None:
                conn.connect()
            retime(conn)
            conn.request("POST", self._route, body, headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json",
                "Accept": "application/json", "Accept-Encoding": "identity",
            })
            retime(conn)
            with conn.getresponse() as response:
                if response.status in (429, 503):
                    wait = response.getheader("Retry-After", "")
                    fallback = 60 if response.status == 429 else 3
                    seconds = int(wait) if re.fullmatch(r"[0-9]{1,9}", wait) else fallback
                    self._budget.pause(max(1, seconds))
                    raise VoiceReadError("rate_limited" if response.status == 429 else "unavailable")
                if response.status in (401, 403):
                    raise VoiceReadError("denied")
                if (response.status != 200 or response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json"
                        or response.getheader("Content-Encoding", "identity").lower() != "identity"
                        or (response.length is not None and response.length > self._max_bytes)):
                    raise ValueError("Unexpected response")
                buf = bytearray()
                while True:
                    retime(conn)
                    chunk = response.read1(min(65536, self._max_bytes + 1 - len(buf)))
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > self._max_bytes:
                        raise ValueError("Response too large")
                if response.length:
                    raise ValueError("Incomplete response")
            remaining()
            obj = parse_voice_json(buf)
            if token in json.dumps(obj, ensure_ascii=False):
                raise ValueError("Unexpected response")
            remaining()
            return obj
        except Exception:
            self._drop()
            raise
