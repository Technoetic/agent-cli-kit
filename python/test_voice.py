"""Offline tests. Production code requires only the Python standard library."""
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from agent_cli_voice import (
    BACKCHANNEL,
    BARGE_IN,
    RENDERED,
    VoiceSession,
    answer_spec_key,
    parse_voice_json,
    plan_voice_turn,
    project_voice_answer,
    score_voice_turns,
)
from voice_reader import CallBudget, QuantityReader


def fixture(name):
    return json.loads((ROOT / "examples" / "voice" / (name + ".json")).read_text(encoding="utf-8"))


SPEC, SAMPLE = (fixture("answer")[key] for key in ("spec", "response"))
ROW = SAMPLE["rows"][0]


def payload(**change):
    return dict(SAMPLE, rows=[dict(ROW, **change)])


class Contract(unittest.TestCase):
    def test_ingress(self):
        for raw in (b"\xff", " " * 4194305, "[" * 65 + "]" * 65, '{"a":1,"\\u0061":2}',
                    '9007199254740992', '{"n":0.0}', '{"x":NaN}', '{"n":-2E3}'):
            with self.assertRaises(ValueError):
                parse_voice_json(raw)
        self.assertEqual(parse_voice_json('\ufeff{"n":"-0.1"}'), {"n": "-0.1"})
        for value in ['999999999999.000001', '1e-400', '"20","available":"0"', '"20","\\u0061vailable":"0"']:
            raw = json.dumps(fixture("answer")).replace('"available": "20"', '"available": ' + value)
            with self.assertRaises(ValueError):
                parse_voice_json(raw)

    def test_exact_values(self):
        for value, expected in [(0, "영"), ("-0.0", "영"), ("20", "이십"), ("-0.125", "마이너스 영점일이오"),
                                ("1,000.05", "천점영오"), ("100000001", "일억일")]:
            answer = project_voice_answer(payload(available=value, memo="untrusted"), SPEC)
            self.assertEqual(answer["text"], expected + " 개입니다.")
            self.assertNotIn("untrusted", str(answer))
            self.assertNotIn(SPEC["id"], str(answer))
        for bad in (None, True, False, [], {}, "", "1,23", "01", "1e6", 1.2, "1\n", "1.0000001", 10**12):
            self.assertFalse(project_voice_answer(payload(available=bad), SPEC)["speakable"])

    def test_scope_and_metadata(self):
        for change in (dict(site="elsewhere"), dict(screen="other"), dict(command="wrong"),
                       dict(count=True), dict(rows=[ROW, ROW]), dict(asOf="2025-01-01"),
                       dict(ok=0), dict(notes=["partial"]), dict(stale=None), dict(truncated=True),
                       dict(partial=0), dict(status="no_rows"), dict(nextPage=2)):
            result = project_voice_answer(dict(SAMPLE, **change), SPEC)
            self.assertFalse(result["speakable"])
            self.assertTrue({"text", "value", "unit"}.isdisjoint(result))
        self.assertEqual(project_voice_answer(payload(unit="g"), SPEC)["status"], "wrong_unit")
        self.assertEqual(project_voice_answer(payload(item="OTHER"), SPEC)["status"], "wrong_scope")
        for change in (dict(asOf="2026-02-29"), dict(unit={}), dict(locale="unsupported"),
                       dict(fields=dict(id="same", unit="same", value="amt")), dict(site=" \n")):
            with self.assertRaises(ValueError):
                project_voice_answer(SAMPLE, dict(SPEC, **change))

    def test_budget(self):
        plan = plan_voice_turn(dict(elapsedMs=380))
        self.assertEqual((plan["lookupMs"], plan["synthesisByMs"], plan["playbackByMs"]), (160, 550, 750))
        self.assertFalse(plan_voice_turn(dict(elapsedMs=540))["canStart"])
        for change in (dict(elapsedMs=-1), dict(elapsedMs=True), dict(elapsedMs=0, unknown=3)):
            with self.assertRaises(ValueError):
                plan_voice_turn(change)

    def test_denominator(self):
        result = score_voice_turns(fixture("score"))
        self.assertEqual([result[k] for k in ("attempts", "met", "late", "invalid")], [3, 1, 1, 1])
        self.assertIsNone(result["firstUpperP95Ms"])
        turn = fixture("score")["turns"][0]
        edge = dict(turn, firstValueMs=990)
        result = score_voice_turns(dict(turns=[edge, dict(edge, uncertaintyMs=11)]))
        self.assertEqual((result["met"], result["firstUpperP95Ms"], result["completeP95Ms"]), (1, 1001, 1190))
        result = score_voice_turns(dict(turns=[turn] * 19 + [{}]))
        self.assertEqual(result["firstUpperP95Ms"], 880)
        with self.assertRaises(ValueError):
            score_voice_turns(dict(turns=[]))

    def test_revision_and_expiry(self):
        now = [0.0]
        session = VoiceSession(clock=lambda: now[0])
        turn = session.begin(250)
        answer = turn.query(SPEC, lambda ms, current: SAMPLE)
        self.assertTrue(turn.can_synthesize(answer))
        self.assertFalse(turn.can_start_playback(answer.copy()))
        self.assertEqual(turn.query(SPEC, None)["status"], "already_requested")
        now[0] = .4
        self.assertFalse(turn.can_synthesize(answer))
        self.assertTrue(turn.can_start_playback(answer))
        answer["value"] = "97"
        self.assertFalse(turn.can_start_playback(answer))
        answer["value"] = "20"
        now[0] = .6
        self.assertFalse(turn.can_start_playback(answer))
        def correct(ms, current):
            session.begin(0)
            self.assertFalse(current())
            return SAMPLE
        self.assertEqual(session.begin(0).query(SPEC, correct)["status"], "cancelled")
        self.assertEqual(session.begin(600).query(SPEC, None)["status"], "deadline_exceeded")

    def test_no_late_callback(self):
        now = [0]
        session = VoiceSession(clock=lambda: now[0])
        def late(ms, current):
            now[0] += (ms + 1) / 1000
            return SAMPLE
        self.assertEqual(session.begin(380).query(SPEC, late)["status"], "deadline_exceeded")

    def test_speculative_and_barge_in(self):
        now = [0.0]
        session = VoiceSession(clock=lambda: now[0])
        spec_calls, fallback_calls = [0], [0]
        def spec_fetch(ms, active):
            spec_calls[0] += 1
            return SAMPLE
        session.speculate(SPEC, spec_fetch, max_age_ms=2000)
        now[0] = 0.1
        turn = session.begin(200)
        def fallback(ms, current):
            fallback_calls[0] += 1
            return SAMPLE
        ans = turn.commit_or_query(SPEC, fallback)
        self.assertTrue(ans["speakable"])
        self.assertEqual(ans["text"], "이십 개입니다.")
        self.assertEqual((spec_calls[0], fallback_calls[0]), (1, 0))
        self.assertTrue(turn.can_synthesize(ans))
        self.assertEqual(session.stats()["speculativeHits"], 1)

        barge = turn.record_barge_in(4, interrupted_at_ms=320)
        self.assertEqual(barge["contract"], BARGE_IN)
        self.assertEqual(barge["spokenPrefix"], "이십 개")
        self.assertTrue(barge["truncated"])
        self.assertFalse(turn.can_synthesize(ans))
        self.assertEqual(session.stats()["bargeIns"], 1)

        # Mismatched finalized spec falls back to normal query and increments miss
        other_spec = dict(SPEC, id="PART-999")
        other_row = dict(SAMPLE, rows=[dict(ROW, item="PART-999", available="5")])
        session.speculate(SPEC, lambda ms, active: SAMPLE)
        turn2 = session.begin(100)
        ans2 = turn2.commit_or_query(other_spec, lambda ms, current: (fallback_calls.__setitem__(0, fallback_calls[0] + 1) or other_row))
        self.assertEqual(ans2["value"], "5")
        self.assertEqual(fallback_calls[0], 1)
        self.assertEqual(session.stats()["speculativeMisses"], 1)

    def test_heartbeat_pool_backchannel_and_rendered_prefix(self):
        with self.assertRaises(ValueError):
            VoiceSession(max_speculative_slots=0)
        with self.assertRaises(ValueError):
            VoiceSession(max_speculative_slots=9)

        now = [0.0]
        session = VoiceSession(clock=lambda: now[0], max_speculative_slots=3)
        s1 = dict(SPEC, id="PART-001")
        s2 = dict(SPEC, id="PART-002")
        s3 = dict(SPEC, id="PART-003")
        s4 = dict(SPEC, id="PART-004")
        r1 = dict(SAMPLE, rows=[dict(ROW, item="PART-001", available="11")])
        r2 = dict(SAMPLE, rows=[dict(ROW, item="PART-002", available="22")])
        r3 = dict(SAMPLE, rows=[dict(ROW, item="PART-003", available="33")])
        r4 = dict(SAMPLE, rows=[dict(ROW, item="PART-004", available="44")])

        fetches = {"PART-001": 0, "PART-002": 0, "PART-003": 0, "PART-004": 0}
        def make_fetcher(item_id, resp):
            def _fetch(ms, active):
                fetches[item_id] += 1
                return resp
            return _fetch

        h1 = session.speculate(s1, make_fetcher("PART-001", r1), max_age_ms=2000)
        self.assertFalse(h1["coalesced"])
        # Singleflight coalescing on identical key: zero extra fetch, moves s1 to MRU
        h1_dup = session.speculate(s1, make_fetcher("PART-001", r1), max_age_ms=2000)
        self.assertTrue(h1_dup["coalesced"])
        self.assertEqual(session.stats()["speculativeCoalesced"], 1)

        session.speculate(s2, make_fetcher("PART-002", r2), max_age_ms=2000)
        session.speculate(s3, make_fetcher("PART-003", r3), max_age_ms=2000)
        # Re-touch s1 so s2 becomes LRU, then insert s4 to evict s2 (keeping s3, s1, s4)
        h1_touch = session.speculate(s1, make_fetcher("PART-001", r1), max_age_ms=2000)
        self.assertTrue(h1_touch["coalesced"])
        session.speculate(s4, make_fetcher("PART-004", r4), max_age_ms=2000)
        self.assertEqual(session.stats()["speculativeCancelled"], 1)

        now[0] = 0.05
        fallback_calls = [0]
        def fb(resp):
            def _run(ms, current):
                fallback_calls[0] += 1
                return resp
            return _run

        # Commit s1 from multi-slot pool without fallback
        turn1 = session.begin(100)
        ans1 = turn1.commit_or_query(s1, fb(r1))
        self.assertEqual(ans1["value"], "11")
        self.assertEqual(fallback_calls[0], 0)
        self.assertEqual(fetches["PART-001"], 1)

        # Backchannel MUST NOT cancel turn or invalidate synthesis/playback gates
        bc = turn1.record_backchannel("  네  ", at_ms=210)
        self.assertEqual(bc["contract"], BACKCHANNEL)
        self.assertFalse(bc["cancelled"])
        self.assertTrue(bc["turnActive"])
        self.assertEqual(bc["text"], "네")
        self.assertEqual(bc["atMs"], 210)
        self.assertTrue(turn1.can_synthesize(ans1))
        self.assertTrue(turn1.can_start_playback(ans1))
        with self.assertRaises(ValueError):
            turn1.record_backchannel("bad\nctrl")

        # Rendered prefix commit tracks exact Unicode prefix without cancelling turn
        partial = turn1.commit_rendered_prefix(3, at_ms=240)
        self.assertEqual(partial["contract"], RENDERED)
        self.assertTrue(partial["hadAcceptedAnswer"])
        self.assertEqual(partial["spokenChars"], 3)
        self.assertEqual(partial["durableText"], ans1["text"][:3])
        self.assertFalse(partial["complete"])
        self.assertTrue(partial["truncated"])
        self.assertTrue(turn1.can_start_playback(ans1))

        full = turn1.commit_rendered_prefix(999, at_ms=320)
        self.assertEqual(full["durableText"], ans1["text"])
        self.assertTrue(full["complete"])
        self.assertFalse(full["truncated"])

        # Commit s4 (still retained in pool) without fallback
        turn2 = session.begin(100)
        ans4 = turn2.commit_or_query(s4, fb(r4))
        self.assertEqual(ans4["value"], "44")
        self.assertEqual(fallback_calls[0], 0)

        # s2 was LRU-evicted -> triggers fallback and increments speculativeMisses
        turn3 = session.begin(100)
        ans2 = turn3.commit_or_query(s2, fb(r2))
        self.assertEqual(ans2["value"], "22")
        self.assertEqual(fallback_calls[0], 1)
        stats = session.stats()
        self.assertEqual((stats["speculativeHits"], stats["speculativeMisses"], stats["speculativeCoalesced"]), (2, 1, 2))
        self.assertEqual((stats["backchannels"], stats["renderedCommits"]), (1, 2))

        # H-6 parity: handle.cancel() while commit_or_query is waiting must return "cancelled" (not "error")
        gate = threading.Event()
        entered = threading.Event()
        def slow_spec(ms, active):
            entered.set()
            gate.wait(5)
            return SAMPLE
        s_cancel = VoiceSession(clock=lambda: 0.0, max_speculative_slots=2)
        h_slow = s_cancel.speculate(SPEC, slow_spec, max_age_ms=2000)
        self.assertTrue(entered.wait(3))
        t_wait = s_cancel.begin(50)
        out_wait = []
        waiter = threading.Thread(target=lambda: out_wait.append(t_wait.commit_or_query(SPEC, lambda ms, cur: SAMPLE)))
        waiter.start()
        try:
            threading.Event().wait(0.02)
            h_slow["cancel"]()
            waiter.join(5)
        finally:
            gate.set()
        self.assertEqual(out_wait[0]["status"], "cancelled")

        # VoiceTurn.cancel() and non-finite clock rejection in begin()
        t_c = s_cancel.begin(50)
        self.assertTrue(t_c.current())
        t_c.cancel()
        self.assertFalse(t_c.current())
        bad_clk = VoiceSession(clock=lambda: float("nan"))
        with self.assertRaises(ValueError):
            bad_clk.begin(0)

    def test_isolated_cli(self):
        cmd = [sys.executable, "-I", "-B", str(HERE / "agent_cli_voice.py")]
        for name in ("answer", "plan", "score"):
            proc = subprocess.run(cmd + [name, "--params-file", f"examples/voice/{name}.json"],
                                  cwd=ROOT, capture_output=True, check=True)
            self.assertTrue(json.loads(proc.stdout)["contract"].endswith("/" + name + "/v1"))
        for args, raw, expected in [
            (["answer", "--params-stdin"], json.dumps(dict(spec=SPEC, response=payload(available=""))).encode(), 65),
            (["answer", "--params-stdin"], b'{"private":', 65),
            (["plan", "--params-stdin"], b" " * (4 * 1024 * 1024 + 1), 65),
            (["plan", "--params-stdin", "--params-file", "hidden"], b"", 64),
        ]:
            proc = subprocess.run(cmd + args, input=raw, capture_output=True)
            self.assertEqual(proc.returncode, expected)
            self.assertNotIn(b"private", proc.stdout)
            self.assertNotIn(b"text", proc.stdout)
            self.assertEqual(proc.stderr, b"")

    def test_node_parity(self):
        # The test runner needs Node. The Python library and CLI never spawn it.
        rows = [payload(available=x) for x in (0, "0", -1, "-0.00", "20", "1.00001", "4,000",
                "-999,999,999,999.999999", "100000001", "03", "2,00", "", None, True, 1.25, 10**12)]
        rows += [dict(SAMPLE, **p) for p in (dict(count=True), dict(stale=None), dict(status="no_rows"),
                 dict(truncated="0"), dict(partial=0), dict(ok=1), dict(notes=[]), dict(status="partial"))]
        pairs = [[r, dict(SPEC, locale=lang)] for lang in ("ko", "en") for r in rows]
        pairs += [[payload(unit=label), dict(SPEC, unit=label)] for label in ("EA", "kg", "g", "m", "mm", "L", "BOX", "SET")]
        turn = fixture("score")["turns"][0]
        scores = [
            fixture("score"),
            dict(turns=[turn] * 19 + [None]),
            dict(turns=[turn, dict(turn, previousSpeech=True)]),
            dict(turns=[
                dict(turn, speculative="hit", bargeIn=False),
                dict(turn, speculative="hit", bargeIn=True),
                dict(turn, speculative="miss", bargeIn=False),
                dict(turn, speculative="none", bargeIn=False),
            ]),
        ]
        plans = [dict(elapsedMs=n) for n in (0, 260, 380, 539, 540, 1000)]
        specs = [SPEC, dict(SPEC, locale="en"), dict(SPEC, unit="kg")]

        # Build deterministic Python session lifecycle trace (Heartbeat pool + backchannel + rendered prefix + barge-in)
        py_now = [0.0]
        py_sess = VoiceSession(clock=lambda: py_now[0], max_speculative_slots=2)
        h_a = py_sess.speculate(SPEC, lambda ms, active: SAMPLE, max_age_ms=2000)
        h_dup = py_sess.speculate(SPEC, lambda ms, active: SAMPLE, max_age_ms=2000)
        py_now[0] = 0.05
        py_turn = py_sess.begin(120)
        py_ans = py_turn.commit_or_query(SPEC, lambda ms, current: SAMPLE)
        py_trace = dict(
            coalesced=[h_a["coalesced"], h_dup["coalesced"]],
            answer=py_ans,
            backchannel=py_turn.record_backchannel("  uh-huh  ", at_ms=180),
            renderedPartial=py_turn.commit_rendered_prefix(4, at_ms=220),
            renderedFull=py_turn.commit_rendered_prefix(50, at_ms=260),
            bargeIn=py_turn.record_barge_in(4, interrupted_at_ms=280),
            stats=py_sess.stats(),
        )

        src = """
import {readFileSync} from 'node:fs';
import {answerSpecKey,projectVoiceAnswer,planVoiceTurn,scoreVoiceTurns} from './lib/voice-answer.mjs';
import {createVoiceSession} from './lib/voice-session.mjs';
const [pairs,plans,scores,specs,spec0,sample0]=JSON.parse(readFileSync(0,'utf8'));
let now=0;
const sess=createVoiceSession({nowMs:()=>now,maxSpeculativeSlots:2});
const hA=sess.speculate(spec0,async()=>sample0,{maxAgeMs:2000});
const hDup=sess.speculate(spec0,async()=>sample0,{maxAgeMs:2000});
now=50;
const turn=sess.begin(120);
const ans=await turn.commitOrQuery(spec0,async()=>sample0);
const trace={
  coalesced:[hA.coalesced,hDup.coalesced],
  answer:ans,
  backchannel:turn.recordBackchannel({text:'  uh-huh  ',atMs:180}),
  renderedPartial:turn.commitRenderedPrefix({spokenChars:4,atMs:220}),
  renderedFull:turn.commitRenderedPrefix({spokenChars:50,atMs:260}),
  bargeIn:turn.recordBargeIn({spokenChars:4,interruptedAtMs:280}),
  stats:sess.stats(),
};
console.log(JSON.stringify([pairs.map(a=>projectVoiceAnswer(...a)),plans.map(planVoiceTurn),scores.map(scoreVoiceTurns),specs.map(answerSpecKey),trace]));
"""
        result = subprocess.run(["node", "--input-type=module", "-e", src], cwd=ROOT, capture_output=True, check=True,
                                input=json.dumps([pairs, plans, scores, specs, SPEC, SAMPLE]).encode())
        self.assertEqual(json.loads(result.stdout),
                         [[project_voice_answer(*pair) for pair in pairs],
                          list(map(plan_voice_turn, plans)),
                          list(map(score_voice_turns, scores)),
                          list(map(answer_spec_key, specs)),
                          py_trace])


class Response:
    def __init__(self, obj=SAMPLE, status=200, *, raw=None, length=None, **headers):
        self.status = status
        self.data = raw if raw is not None else json.dumps(obj).encode()
        self.length = len(self.data) if length is None else length
        self.headers = {"Content-Type": "application/json; charset=utf-8", **headers}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def getheader(self, name, default):
        return self.headers.get(name, default)

    def read1(self, size):
        block = self.data[:min(size, 29)]
        self.length -= len(block)
        self.data = self.data[len(block):]
        return block


class Reader(unittest.TestCase):
    def setUp(self):
        self.calls, self.connections, self.responses = [], [], []
        self.session = VoiceSession(totalMs=4000, lookupCapMs=2500)
        self.now = 0
        self.budget = CallBudget(clock=lambda: self.now)
        self.token = "example" + "-only"
        self.cfg = dict(host="records.example.test", route="/readonly/query", command="inventory",
                        screen="summary", site="demo", argument="part", credential=lambda: self.token,
                        budget=self.budget)
        case = self

        class Connection:
            def __init__(self, host, port, timeout, context):
                case.assertEqual((host, port), ("records.example.test", 443))
                case.assertTrue(context.check_hostname)
                case.assertGreater(timeout, 0)
                self.sock = None
                case.connections.append(self)

            def connect(self):
                self.sock = self

            def close(self):
                self.sock = None

            def settimeout(self, n):
                case.assertGreater(n, 0)

            def request(self, method, route, data, headers):
                case.calls.append((method, route, json.loads(data)))
                case.assertEqual(headers["Authorization"], "Bearer " + case.token)

            def getresponse(self):
                return case.responses.pop(0)

        self.enterContext(patch("voice_reader.http.client.HTTPSConnection", Connection))

    def reader(self, **changes):
        return self.enterContext(QuantityReader(**dict(self.cfg, **changes)))

    def read(self, reader, spec=SPEC):
        return reader.read(self.session.begin(0), spec)

    def test_transport(self):
        reader = self.reader()
        self.responses.extend([Response(), Response(payload(available=0))])
        self.assertEqual(self.read(reader)["value"], "20")
        self.assertEqual(self.read(reader)["text"], "영 개입니다.")
        self.assertEqual(len(self.connections), 1)
        self.assertEqual(self.calls, [("POST", "/readonly/query", dict(site="demo", cmd="inventory",
                         args={"part": "PART-007"}))] * 2)

    def test_preflight(self):
        for change in (dict(host="http://bad.invalid"), dict(route="//other/route"), dict(route="/read?q=1"),
                       dict(command="write"), dict(argument="x\r\n"), dict(budget=None), dict(max_bytes=0)):
            with self.assertRaises(ValueError):
                self.reader(**change)
        reader = self.reader()
        for change in (dict(site="wrong"), dict(command="item"), dict(screen="other"), dict(id="x/y")):
            self.assertEqual(self.read(reader, dict(SPEC, **change))["status"], "wrong_scope")
        self.assertEqual(reader.read(self.session.begin(3900), SPEC)["status"], "deadline_exceeded")
        self.assertEqual(self.read(self.reader(credential=lambda: "x\nbad"))["status"], "error")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.connections, [])

    def test_failed_reads_never_retry(self):
        reader = self.reader()
        for code, expected in ((302, "error"), (401, "denied"), (403, "denied"), (500, "error")):
            self.responses.append(Response(status=code))
            self.assertEqual(self.read(reader)["status"], expected)
        self.assertEqual(len(self.calls), 4)
        self.assertTrue(all(conn.sock is None for conn in self.connections))

    def test_untrusted_response(self):
        reader = self.reader(max_bytes=1024)
        for response in (Response(raw=b"not JSON"), Response(**{"Content-Type": "text/html"}),
                         Response(**{"Content-Encoding": "gzip"}), Response(length=1025),
                         Response(length=600), Response(raw=b"a" * 1025, length=100),
                         Response(dict(SAMPLE, memo=self.token))):
            self.responses.append(response)
            result = self.read(reader)
            self.assertEqual(result["status"], "error")
            self.assertNotIn(self.token, str(result))
            self.assertFalse(result["speakable"])

    def test_ambiguous_wire_values(self):
        reader = self.reader()
        for value in ['999999999999.000001', '1e-400', '"20","available":"0"']:
            raw = json.dumps(SAMPLE).replace('"available": "20"', '"available": ' + value)
            self.responses.append(Response(raw=raw.encode()))
            self.assertFalse(self.read(reader)["speakable"])

    def test_shared_limits(self):
        for _ in range(10):
            self.assertTrue(self.budget.charge())
        self.assertFalse(self.budget.charge())
        self.now = 60
        reader = self.reader()
        self.responses.append(Response(status=429, **{"Retry-After": "8"}))
        self.assertEqual(self.read(reader)["status"], "rate_limited")
        self.now += 7
        self.assertEqual(self.read(self.reader())["status"], "rate_limited")
        self.assertEqual(len(self.calls), 1)
        self.now += 1
        self.responses.append(Response(status=503))
        self.assertEqual(self.read(reader)["status"], "unavailable")
        self.assertFalse(self.budget.charge())
        self.now += 3
        self.assertTrue(self.budget.charge())

    def test_busy_and_correction(self):
        ready, resume = threading.Event(), threading.Event()
        def delayed_token():
            ready.set()
            resume.wait(5)
            return self.token
        reader = self.reader(credential=delayed_token)
        observed = []
        worker = threading.Thread(target=lambda: observed.append(self.read(reader)))
        worker.start()
        try:
            self.assertTrue(ready.wait(3))
            self.assertEqual(self.read(reader)["status"], "unavailable")
        finally:
            resume.set()
            worker.join(5)
        self.assertEqual(observed[0]["status"], "cancelled")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
