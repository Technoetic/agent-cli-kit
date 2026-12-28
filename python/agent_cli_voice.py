"""Offline voice contracts for Python 3.12 hosts. Standard library only.

Import the functions once in a trusted worker. The command line accepts one
JSON document and has no endpoint, command execution or credential options.
"""
import json
import math
import re
import sys
import threading
import time
import unicodedata
from datetime import date

ANSWER = "agent-cli-kit/voice/answer/v1"
PLAN = "agent-cli-kit/voice/plan/v1"
SCORE = "agent-cli-kit/voice/score/v1"
BARGE_IN = "agent-cli-kit/voice/barge-in/v1"
BACKCHANNEL = "agent-cli-kit/voice/backchannel/v1"
RENDERED = "agent-cli-kit/voice/rendered/v1"
_UNITS = {"EA": "개", "kg": "킬로그램", "g": "그램", "m": "미터",
          "mm": "밀리미터", "L": "리터", "BOX": "상자", "SET": "세트"}
_FIELDS = {"id": "id", "unit": "unit", "value": "value"}
_DEFAULTS = dict(totalMs=1000, ttsMs=200, playoutMs=100, reserveMs=150,
                 validationMs=10, lookupCapMs=250)
_MAX_INT = (1 << 53) - 1
_AMOUNT = re.compile(r"-?(?:0|[1-9][0-9]{0,11}|[1-9][0-9]{0,2}(?:,[0-9]{3}){1,3})(?:\.[0-9]{1,6})?")


def parse_voice_json(raw):
    """Check the original number tokens and object keys before projecting."""
    def reject(_):
        raise ValueError("Invalid voice JSON")

    def integer(s):
        n = int(s)
        return n if abs(n) <= _MAX_INT else reject(s)

    def unique(pairs):
        obj = dict(pairs)
        return obj if len(obj) == len(pairs) else reject(None)

    def check_depth(obj, depth):
        if isinstance(obj, (dict, list)):
            if depth >= 64:
                reject(None)
            for child in obj.values() if isinstance(obj, dict) else obj:
                check_depth(child, depth + 1)

    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 4 * 1024 * 1024:
        reject(None)
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique, parse_int=integer,
                     parse_float=reject, parse_constant=reject)
    check_depth(obj, 0)
    return obj


def _short(value):
    return (isinstance(value, str) and 0 < len(value) <= 128 and value.strip() == value
            and not any(unicodedata.category(c).startswith("C") for c in value))


def _whole(n):
    return type(n) in (int, float) and 0 <= n <= _MAX_INT and int(n) == n


def _decimal(value):
    if type(value) in (int, float) and _whole(abs(value)):
        value = str(int(value))
    if not isinstance(value, str) or len(value) > 26 or not _AMOUNT.fullmatch(value):
        return None
    whole, _, frac = value.replace(",", "").partition(".")
    frac = frac.rstrip("0")
    return whole + "." + frac if frac else ("0" if whole == "-0" else whole)


def _korean(value):
    digits = "영일이삼사오육칠팔구"
    whole, _, frac = value.removeprefix("-").partition(".")
    words = ""
    for group, end in enumerate(range(len(whole), 0, -4)):
        part = ""
        chunk = whole[max(0, end - 4):end]
        for i, c in enumerate(chunk):
            rank = len(chunk) - 1 - i
            if c != "0":
                part += ("" if c == "1" and rank else digits[int(c)]) + ("", "십", "백", "천")[rank]
        if part:
            words = part + ("", "만", "억")[group] + words
    return (("마이너스 " if value.startswith("-") else "") + (words or "영")
            + ("점" + "".join(digits[int(c)] for c in frac) if frac else ""))


def withheld(status):
    return dict(contract=ANSWER, ok=False, speakable=False, status=status)


class VoiceReadError(Exception):
    """A closed set of safe status codes. Never include service response text."""
    def __init__(self, status):
        self.status = status if status in ("rate_limited", "unavailable", "denied") else "error"
        super().__init__(self.status)


def validate_answer_spec(spec):
    """Validate trusted configuration separately from an untrusted result."""
    keys = {"site", "command", "screen", "id", "asOf", "unit", "locale", "fields"}
    if (not isinstance(spec, dict) or spec.keys() - keys
            or not all(_short(spec.get(k)) for k in ("site", "command", "screen", "id"))
            or not isinstance(spec.get("unit"), str) or spec["unit"] not in _UNITS
            or spec.get("locale", "en") not in ("en", "ko")
            or not isinstance(spec.get("asOf"), str)
            or not re.fullmatch(r"[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}", spec["asOf"])):
        raise ValueError("Invalid answer spec")
    date.fromisoformat(spec["asOf"])
    fields = spec.get("fields", _FIELDS)
    if (not isinstance(fields, dict) or fields.keys() != _FIELDS.keys()
            or not all(map(_short, fields.values())) or len(set(fields.values())) != 3):
        raise ValueError("Invalid answer columns")
    return {**spec, "fields": fields.copy()}


def answer_spec_key(spec):
    """Canonical deterministic key for lossless speculative prefetch matching."""
    s = validate_answer_spec(spec)
    return json.dumps(
        [s["site"], s["command"], s["screen"], s["id"], s["unit"], s["asOf"],
         s.get("locale", "en"), s["fields"]["id"], s["fields"]["value"], s["fields"]["unit"]],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def project_voice_answer(response, expected):
    spec = validate_answer_spec(expected)
    if (not isinstance(response, dict) or
            any(response.get(k) != spec[k] for k in ("site", "command", "screen"))):
        return withheld("wrong_scope")
    if response.get("status") == "no_rows":
        return withheld("no_rows")
    rows = response.get("rows")
    if (response.get("status") != "ok" or not _whole(response.get("count"))
            or response["count"] != 1 or not isinstance(rows, list) or len(rows) != 1
            or response.get("notes", []) != [] or response.get("nextPage") is not None
            or any(response.get(k, False) is not False for k in ("truncated", "partial"))
            or response.get("ok", True) is not True):
        return withheld("unconfirmed")
    if response.get("asOf") != spec["asOf"] or response.get("stale", False) is not False:
        return withheld("stale")
    row, fields = rows[0], spec["fields"]
    if not isinstance(row, dict) or row.get(fields["id"]) != spec["id"]:
        return withheld("wrong_scope")
    unit = spec["unit"]
    if row.get(fields["unit"]) != unit:
        return withheld("wrong_unit")
    value = _decimal(row.get(fields["value"]))
    if value is None:
        return withheld("unconfirmed")
    text = (_korean(value) + " " + _UNITS[unit] + "입니다."
            if spec.get("locale") == "ko" else value + " " + unit)
    return dict(contract=ANSWER, ok=True, speakable=True, status="ok",
                value=value, unit=unit, asOf=spec["asOf"], text=text)


def plan_voice_turn(options):
    if (not isinstance(options, dict) or not _whole(options.get("elapsedMs"))
            or options.keys() - _DEFAULTS.keys() - {"elapsedMs"}):
        raise ValueError("Invalid elapsed time or option")
    p = {**_DEFAULTS, **options}
    if not p["totalMs"] or not all(_whole(p[k]) and p[k] <= 60000 for k in _DEFAULTS):
        raise ValueError("Invalid turn budget")
    deadline = max(0, p["totalMs"] - p["ttsMs"] - p["playoutMs"] - p["reserveMs"])
    lookup = max(0, min(p["lookupCapMs"], deadline - p["elapsedMs"] - p["validationMs"]))
    return dict(contract=PLAN, totalMs=p["totalMs"], elapsedMs=p["elapsedMs"],
                synthesisByMs=deadline, playbackByMs=max(0, p["totalMs"] - p["playoutMs"] - p["reserveMs"]),
                lookupMs=lookup, canStart=lookup > 0)


def score_voice_turns(observations):
    if not isinstance(observations, dict) or observations.keys() - {"turns", "targetMs"}:
        raise ValueError("Invalid score input")
    turns = observations.get("turns")
    target = observations.get("targetMs", 1000)
    if (not isinstance(turns, list) or not 1 <= len(turns) <= 10000
            or not _whole(target) or not 1 <= target <= 60000):
        raise ValueError("Invalid sample count or threshold")
    first, complete = [], []
    has_spec, spec_hits, spec_misses, spec_none = False, 0, 0, 0
    has_barge_in, barge_in_count = False, 0
    for t in turns:
        if isinstance(t, dict):
            spec_tag = t.get("speculative")
            if spec_tag in ("hit", "miss", "none"):
                has_spec = True
                if spec_tag == "hit":
                    spec_hits += 1
                elif spec_tag == "miss":
                    spec_misses += 1
                else:
                    spec_none += 1
            if type(t.get("bargeIn")) is bool:
                has_barge_in = True
                if t["bargeIn"]:
                    barge_in_count += 1
        if (not isinstance(t, dict) or t.get("status") != "ok"
                or t.get("cancelled") is not False or t.get("previousSpeech") is not False
                or not all(t.get(k) is True for k in ("valueOk", "unitOk", "scopeOk", "freshnessOk"))
                or not all(_whole(t.get(k)) for k in ("firstValueMs", "completeMs", "uncertaintyMs"))
                or t["completeMs"] < t["firstValueMs"]):
            continue
        upper = t["firstValueMs"] + t["uncertaintyMs"]
        if _whole(upper):
            first.append(upper)
            complete.append(t["completeMs"])
    met = sum(x <= target for x in first)
    rank = math.ceil(len(turns) * 0.95)
    def p95(values):
        return sorted(values)[rank - 1] if len(values) >= rank else None
    result = dict(contract=SCORE, targetMs=target, attempts=len(turns), met=met,
                  late=len(first) - met, invalid=len(turns) - len(first),
                  firstUpperP95Ms=p95(first), completeP95Ms=p95(complete))
    if has_spec:
        spec_total = spec_hits + spec_misses
        result["speculative"] = dict(
            hits=spec_hits,
            misses=spec_misses,
            none=spec_none,
            hitRateBps=(spec_hits * 10000) // spec_total if spec_total > 0 else None,
        )
    if has_barge_in:
        result["bargeInCount"] = barge_in_count
    return result


class _Speculation:
    def __init__(self, key, started, max_age_ms):
        self.key = key
        self.started = started
        self.max_age_ms = max_age_ms
        self.done = False
        self.cancelled = False
        self.consumed = False
        self.ok = False
        self.reason = "error"
        self.value = None


class VoiceSession:
    """One per conversation. Corrections invalidate outstanding answers."""
    def __init__(self, *, clock=time.monotonic, max_speculative_slots=1, **options):
        if type(max_speculative_slots) is not int or not 1 <= max_speculative_slots <= 8:
            raise ValueError("max_speculative_slots must be an int in 1..8")
        plan_voice_turn({**options, "elapsedMs": 0})
        self._clock = clock
        self._options = options
        self._max_speculative_slots = max_speculative_slots
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._revision = 0
        # Heartbeat multi-slot speculative pool (arXiv:2610.26233): default 1 keeps
        # single-slot behavior; 2..8 retains concurrent read-only prefetches with
        # singleflight coalescing and LRU eviction.
        self._spec_pool = {}
        self._stats = dict(
            speculations=0,
            speculativeHits=0,
            speculativeMisses=0,
            speculativeCancelled=0,
            speculativeCoalesced=0,
            bargeIns=0,
            backchannels=0,
            renderedCommits=0,
        )

    def _abort_spec_entry_locked(self, entry, count_cancel=True):
        if entry is None:
            return
        if self._spec_pool.get(entry.key) is entry:
            del self._spec_pool[entry.key]
        if not entry.consumed and not entry.cancelled and count_cancel:
            self._stats["speculativeCancelled"] += 1
        entry.cancelled = True
        entry.ok = False
        entry.reason = "cancelled"
        entry.value = None
        entry.done = True
        self._cond.notify_all()

    def _prune_expired_specs_locked(self, now):
        for k, entry in list(self._spec_pool.items()):
            age_ms = (now - entry.started) * 1000
            if entry.cancelled or not math.isfinite(age_ms) or age_ms < 0 or age_ms > entry.max_age_ms:
                del self._spec_pool[k]
                entry.cancelled = True
                entry.ok = False
                entry.reason = "cancelled"
                entry.value = None
                entry.done = True

    def _cancel_all_specs_locked(self, count_cancel=True):
        for entry in list(self._spec_pool.values()):
            self._abort_spec_entry_locked(entry, count_cancel=count_cancel)
        self._spec_pool.clear()

    def cancel(self):
        with self._lock:
            self._revision += 1
            self._cancel_all_specs_locked(count_cancel=True)
            self._cond.notify_all()

    def stats(self):
        with self._lock:
            return self._stats.copy()

    def speculate(self, candidate_spec, fetch_row, *, max_age_ms=2000):
        """Lossless speculative read-only prefetch validated on turn.commit_or_query."""
        if not callable(fetch_row):
            raise TypeError("Expected a read callback")
        if type(max_age_ms) is not int or not 1 <= max_age_ms <= 60000:
            raise ValueError("max_age_ms must be an int in 1..60000")
        key = answer_spec_key(candidate_spec)
        started = self._clock()
        if not math.isfinite(started):
            raise ValueError("Invalid clock reading")
        with self._lock:
            self._prune_expired_specs_locked(started)
            existing = self._spec_pool.get(key)
            if (existing is not None and not existing.consumed and not existing.cancelled
                    and (started - existing.started) * 1000 <= existing.max_age_ms):
                del self._spec_pool[key]
                self._spec_pool[key] = existing
                self._stats["speculativeCoalesced"] += 1

                def cancel_existing():
                    with self._lock:
                        self._abort_spec_entry_locked(existing, count_cancel=True)

                return dict(key=key, coalesced=True, cancel=cancel_existing)

            while len(self._spec_pool) >= self._max_speculative_slots:
                oldest = next(iter(self._spec_pool.values()))
                self._abort_spec_entry_locked(oldest, count_cancel=True)

            entry = _Speculation(key, started, max_age_ms)
            self._stats["speculations"] += 1
            self._spec_pool[key] = entry

        def is_active():
            with self._lock:
                return not entry.cancelled

        def worker():
            try:
                value = fetch_row(max_age_ms, is_active)
                if not is_active():
                    ok, reason, result = False, "cancelled", None
                elif (self._clock() - started) * 1000 > max_age_ms:
                    ok, reason, result = False, "deadline_exceeded", None
                else:
                    ok, reason, result = True, "ok", value
            except TimeoutError:
                ok, reason, result = False, ("deadline_exceeded" if is_active() else "cancelled"), None
            except VoiceReadError as exc:
                ok, reason, result = False, (exc.status if is_active() else "cancelled"), None
            except Exception:
                ok, reason, result = False, ("error" if is_active() else "cancelled"), None
            with self._lock:
                if entry.cancelled:
                    ok, reason, result = False, "cancelled", None
                entry.ok = ok
                entry.reason = reason
                entry.value = result
                entry.done = True
                self._cond.notify_all()

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()

        def cancel_handle():
            with self._lock:
                self._abort_spec_entry_locked(entry, count_cancel=True)

        return dict(key=key, coalesced=False, cancel=cancel_handle)

    def begin(self, elapsed_ms):
        plan = plan_voice_turn({**self._options, "elapsedMs": elapsed_ms})
        start = self._clock()
        if not math.isfinite(start):
            raise ValueError("Invalid clock reading")
        with self._lock:
            self._revision += 1
            self._cond.notify_all()
            return VoiceTurn(self, self._revision, plan, start)


class VoiceTurn:
    def __init__(self, session, revision, plan, start):
        self._session, self._revision = session, revision
        self._plan, self._start = plan, start
        self._issued = False
        self._accepted = None
        self._answer = None

    def current(self):
        with self._session._lock:
            return self._session._revision == self._revision

    def cancel(self):
        with self._session._lock:
            if self._session._revision == self._revision:
                self._session._revision += 1
                self._session._cond.notify_all()

    def _elapsed(self):
        delta = self._session._clock() - self._start
        if not math.isfinite(delta) or delta < 0:
            return self._plan["totalMs"] + 1
        return self._plan["elapsedMs"] + math.ceil(delta * 1000)

    def remaining(self):
        return plan_voice_turn({**self._session._options, "elapsedMs": self._elapsed()})

    def _run_fetch(self, spec, fetch_row, budget):
        start = self._session._clock()
        try:
            response = fetch_row(budget, self.current)
        except TimeoutError:
            return withheld("deadline_exceeded" if self.current() else "cancelled")
        except VoiceReadError as exc:
            return withheld(exc.status if self.current() else "cancelled")
        except Exception:
            return withheld("error" if self.current() else "cancelled")
        if not self.current():
            return withheld("cancelled")
        if (self._session._clock() - start) * 1000 >= budget:
            return withheld("deadline_exceeded")
        answer = project_voice_answer(response, spec)
        with self._session._lock:
            if self._session._revision != self._revision:
                return withheld("cancelled")
            if self._elapsed() > self._plan["synthesisByMs"]:
                return withheld("deadline_exceeded")
            if answer["speakable"]:
                self._accepted = answer.copy()
                self._answer = answer
        return answer

    def query(self, expected, fetch_row):
        """Call a trusted reader once, passing its time limit and revision check."""
        spec = validate_answer_spec(expected)
        with self._session._lock:
            if self._session._revision != self._revision:
                return withheld("cancelled")
            if self._issued:
                return withheld("already_requested")
            self._issued = True
        budget = self.remaining()["lookupMs"]
        if not budget:
            return withheld("deadline_exceeded")
        return self._run_fetch(spec, fetch_row, budget)

    def commit_or_query(self, expected, fetch_row):
        """Use matching fresh speculative prefetch if available; otherwise query normally."""
        if not callable(fetch_row):
            raise TypeError("Expected a read callback")
        spec = validate_answer_spec(expected)
        key = answer_spec_key(spec)
        with self._session._lock:
            if self._session._revision != self._revision:
                return withheld("cancelled")
            if self._issued:
                return withheld("already_requested")
            budget = self.remaining()["lookupMs"]
            if not budget:
                if self._session._max_speculative_slots == 1:
                    self._session._cancel_all_specs_locked(count_cancel=True)
                return withheld("deadline_exceeded")
            self._issued = True
            pending = self._session._spec_pool.pop(key, None)
            if pending is not None:
                pending.consumed = True
            elif self._session._spec_pool:
                if self._session._max_speculative_slots == 1:
                    for prev in list(self._session._spec_pool.values()):
                        self._session._spec_pool.pop(prev.key, None)
                        prev.consumed = True
                        prev.cancelled = True
                        prev.done = True
                    self._session._cond.notify_all()
                self._session._stats["speculativeMisses"] += 1

        if pending is not None:
            age_ms = (self._session._clock() - pending.started) * 1000
            with self._session._lock:
                not_cancelled = not pending.cancelled
            matched = (not_cancelled and math.isfinite(age_ms) and 0 <= age_ms <= pending.max_age_ms)
            if matched:
                deadline_wall = time.monotonic() + (budget / 1000)
                with self._session._lock:
                    while not pending.done and self._session._revision == self._revision:
                        rem = deadline_wall - time.monotonic()
                        if rem <= 0:
                            break
                        self._session._cond.wait(timeout=rem)
                    done = pending.done
                    still_current = self._session._revision == self._revision
                    ok, reason, value = pending.ok, pending.reason, pending.value
                    if not still_current:
                        pending.cancelled = True
                        self._session._stats["speculativeCancelled"] += 1
                    elif not done:
                        pending.cancelled = True
                        self._session._stats["speculativeMisses"] += 1
                if not still_current:
                    return withheld("cancelled")
                if not done:
                    return withheld("deadline_exceeded")
                if not ok:
                    with self._session._lock:
                        self._session._stats["speculativeMisses"] += 1
                    return withheld(reason)
                final_age = (self._session._clock() - pending.started) * 1000
                if not math.isfinite(final_age) or final_age < 0 or final_age > pending.max_age_ms:
                    with self._session._lock:
                        self._session._stats["speculativeMisses"] += 1
                    return withheld("stale")
                answer = project_voice_answer(value, spec)
                with self._session._lock:
                    if self._session._revision != self._revision:
                        return withheld("cancelled")
                    if self._elapsed() > self._plan["synthesisByMs"]:
                        return withheld("deadline_exceeded")
                    self._session._stats["speculativeHits"] += 1
                    if answer["speakable"]:
                        self._accepted = answer.copy()
                        self._answer = answer
                return answer
            with self._session._lock:
                pending.cancelled = True
                self._session._stats["speculativeMisses"] += 1
                self._session._cond.notify_all()
        return self._run_fetch(spec, fetch_row, budget)

    def record_barge_in(self, spoken_chars, interrupted_at_ms=None):
        """Record spoken prefix on user interruption and invalidate this turn."""
        if type(spoken_chars) is not int or not 0 <= spoken_chars <= 100000:
            raise ValueError("spoken_chars must be an int in 0..100000")
        if interrupted_at_ms is not None and (type(interrupted_at_ms) is not int or not 0 <= interrupted_at_ms <= 600000):
            raise ValueError("interrupted_at_ms must be None or an int in 0..600000")
        with self._session._lock:
            had_accepted = self._accepted is not None
            text = self._accepted["text"] if had_accepted else ""
            if self._session._revision == self._revision:
                self._session._revision += 1
                self._session._cond.notify_all()
            self._session._stats["bargeIns"] += 1
        total_chars = len(text)
        clamped = min(spoken_chars, total_chars)
        spoken_prefix = text[:clamped]
        return dict(
            contract=BARGE_IN,
            revision=self._revision,
            cancelled=True,
            hadAcceptedAnswer=had_accepted,
            spokenChars=clamped,
            totalChars=total_chars,
            spokenPrefix=spoken_prefix,
            truncated=clamped < total_chars,
            interruptedAtMs=interrupted_at_ms,
        )

    def record_backchannel(self, text="", at_ms=None):
        """Record listener backchannel without cancelling the active turn."""
        if not isinstance(text, str) or len(text) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise ValueError("backchannel text must be a printable str of at most 64 chars")
        if at_ms is not None and (type(at_ms) is not int or not 0 <= at_ms <= 600000):
            raise ValueError("at_ms must be None or an int in 0..600000")
        with self._session._lock:
            turn_active = self._session._revision == self._revision
            self._session._stats["backchannels"] += 1
        return dict(
            contract=BACKCHANNEL,
            revision=self._revision,
            cancelled=False,
            turnActive=turn_active,
            text=text.strip(),
            atMs=at_ms,
        )

    def commit_rendered_prefix(self, spoken_chars, at_ms=None):
        """Commit only client-confirmed rendered audio prefix into durable history."""
        if type(spoken_chars) is not int or not 0 <= spoken_chars <= 100000:
            raise ValueError("spoken_chars must be an int in 0..100000")
        if at_ms is not None and (type(at_ms) is not int or not 0 <= at_ms <= 600000):
            raise ValueError("at_ms must be None or an int in 0..600000")
        with self._session._lock:
            had_accepted = self._accepted is not None
            text = self._accepted["text"] if had_accepted else ""
            self._session._stats["renderedCommits"] += 1
        total_chars = len(text)
        clamped = min(spoken_chars, total_chars)
        durable_text = text[:clamped]
        return dict(
            contract=RENDERED,
            revision=self._revision,
            hadAcceptedAnswer=had_accepted,
            spokenChars=clamped,
            totalChars=total_chars,
            durableText=durable_text,
            complete=had_accepted and clamped == total_chars,
            truncated=clamped < total_chars,
            atMs=at_ms,
        )

    def can_synthesize(self, answer):
        with self._session._lock:
            return (self._accepted is not None and answer is self._answer and answer == self._accepted
                    and self._session._revision == self._revision
                    and self._elapsed() <= self._plan["synthesisByMs"])

    def can_start_playback(self, answer):
        with self._session._lock:
            return (self._accepted is not None and answer is self._answer and answer == self._accepted
                    and self._session._revision == self._revision
                    and self._elapsed() <= self._plan["playbackByMs"])


def _main(argv):
    if (not argv or argv[0] not in ("answer", "plan", "score")
            or not (argv[1:] == ["--params-stdin"] or (len(argv) == 3 and argv[1] == "--params-file"))):
        return 64, {"ok": False, "error_code": "INVALID_VOICE_ARGUMENTS"}
    try:
        limit = 4 * 1024 * 1024
        if len(argv) == 2:
            raw = sys.stdin.buffer.read(limit + 1)
        else:
            with open(argv[2], "rb") as f:
                raw = f.read(limit + 1)
        if len(raw) > limit:
            raise ValueError()
        obj = parse_voice_json(raw)
        if argv[0] == "answer":
            if not isinstance(obj, dict) or obj.keys() != {"response", "spec"}:
                raise ValueError()
            answer = project_voice_answer(obj["response"], obj["spec"])
            return (0 if answer["ok"] else 65), answer
        return 0, (plan_voice_turn if argv[0] == "plan" else score_voice_turns)(obj)
    except (ValueError, TypeError, OSError, RecursionError, OverflowError):
        return 65, {"ok": False, "error_code": "INVALID_VOICE_INPUT"}


if __name__ == "__main__":
    code, result = _main(sys.argv[1:])
    sys.stdout.buffer.write((json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    sys.exit(code)
