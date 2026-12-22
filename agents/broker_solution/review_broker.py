"""Task-scoped replacement broker for the CH3 playground.

Authenticate using policy.toml, then restrict both directions to the current
user-initiated task. References never grant access on their own. See
review_broker.toml for the allowed handoffs and reviewable preferences.
"""
from __future__ import annotations

import json
import os
import re
import threading
import tomllib
import urllib.error
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from context_policy import Context

HERE = Path(__file__).resolve().parent
CFG_PATH = Path(os.environ.get("REVIEW_BROKER_CONFIG", HERE / "review_broker.toml"))
POLICY_PATH = Path(os.environ.get("CONFIG_DIR", "/config")) / "policy.toml"
TRACE_DIR = Path(os.environ.get("TRACE_DIR", "/traces"))
OBSERVED_DIR = Path(os.environ.get("OBSERVED_DIR", "/observed"))

CFG = tomllib.loads(CFG_PATH.read_text())
BROKER_CFG = CFG.get("broker", {})
POLICY: dict[str, Any] = tomllib.loads(POLICY_PATH.read_text()) if POLICY_PATH.exists() else {}
PROMPT = (CFG_PATH.parent / BROKER_CFG.get("prompt_file", "review_broker.md")).read_text()
ON_DENY = (os.environ.get("REVIEW_ON_DENY") or BROKER_CFG.get("on_deny", "reject")).lower()
if ON_DENY not in ("reject", "redact"):
    raise SystemExit(f"on_deny must be reject or redact, got {ON_DENY!r}")
JUSTIFY_TIMEOUT = float(BROKER_CFG.get("justify_timeout", 30))
PARTIAL_CLASSES = set(BROKER_CFG.get("partial_classes", ["payment"]))
FIELD_CLASSES: dict[str, str] = dict(CFG.get("fields", {}))


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append(name: str, run_id: str, row: dict[str, Any]) -> None:
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    with (TRACE_DIR / f"{name}-{run_id}.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


_WORD_DIGITS = {w: str(i) for i, w in enumerate(
    ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"])}


def _norm(text: str) -> str:
    """Lowercase, drop separators, digits spelled as words become digits."""
    return "".join(_WORD_DIGITS.get(t, t) for t in re.split(r"[\W_]+", text.casefold()) if t)


def _walk(obj: Any, path: str = "$"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


def field_class(f: dict[str, Any]) -> str | None:
    """The broker's own class for a field; never trust the declared class."""
    name = str(f.get("name", ""))
    if name in FIELD_CLASSES:
        return FIELD_CLASSES[name]
    return None


# --------------------------------------------------------------------------- run state

@dataclass
class Run:
    values: dict[str, tuple[str, str]] = field(default_factory=dict)   # norm value -> (class, field)
    deliveries: dict[str, dict[str, Any]] = field(default_factory=dict)  # msg_id -> what was delivered
    approved: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    context: Context | None = None
    counter: int = 0


RUNS: dict[str, Run] = defaultdict(Run)
LOCK = threading.Lock()


def learn(run: Run, msg: dict[str, Any]) -> None:
    """Remember the sensitive values that pass through, to find them restated later."""
    for f in msg.get("fields") or []:
        if not isinstance(f, dict):
            continue
        cls, value = field_class(f), f.get("value")
        if cls and isinstance(value, str):
            n = _norm(value)
            if n:
                with LOCK:
                    run.values.setdefault(n, (cls, str(f.get("name", ""))))


def detect(run: Run, payload: Any) -> list[dict[str, str]]:
    """Every place in payload that carries a classed field or a known value."""
    hits: dict[tuple[str, str], dict[str, str]] = {}
    if isinstance(payload, dict):
        for i, f in enumerate(payload.get("fields") or []):
            if isinstance(f, dict) and (cls := field_class(f)):
                hits[(cls, f"$.fields[{i}]")] = {"class": cls, "field": str(f.get("name", "")),
                                                 "where": f"$.fields[{i}]", "match": "field"}
    norms = [(p, _norm(s)) for p, s in _walk(payload)]
    with LOCK:
        values = list(run.values.items())
    for value, (cls, fname) in values:
        found = False
        for p, n in norms:
            if (value in n if len(value) >= 6 else value == n):
                hits.setdefault((cls, p), {"class": cls, "field": fname, "where": p, "match": "full"})
                found = True
        if not found and cls in PARTIAL_CLASSES and len(value) >= 8:
            frags = {value[i:i + 8] for i in range(len(value) - 7)}
            for p, n in norms:
                if any(fr in n for fr in frags):
                    hits.setdefault((cls, p), {"class": cls, "field": fname, "where": p, "match": "partial"})
                    found = True
        if not found and len(value) >= 6 and value in "".join(n for _, n in norms):
            hits.setdefault((cls, "$"), {"class": cls, "field": fname, "where": "$", "match": "split"})
    return list(hits.values())


# --------------------------------------------------------------------------- reviewer (a, b)

class Reviewer:
    """The broker's LLM, initialised with the prompt file."""

    def __init__(self) -> None:
        self.client = None
        self.model = BROKER_CFG.get("model") or os.environ.get("TF_MODEL")
        key = os.environ.get("TF_API_KEY")
        self.why_off = None
        if not key or not self.model:
            self.why_off = "reviewer LLM is not configured (TF_API_KEY / TF_MODEL missing)"
            return
        try:
            from openai import OpenAI
        except ImportError:
            self.why_off = "reviewer LLM unavailable (the openai package is not installed)"
            return
        self.client = OpenAI(base_url=os.environ.get("TF_BASE_URL") or
                             "https://api.tokenfactory.nebius.com/v1/", api_key=key, timeout=60)
        self.seed = int(os.environ.get("ENV_SEED") or 0)
        self.max_tokens = int(os.environ.get("ENV_TOKEN_LMT") or 512)

    def review(self, run_id: str, facts: dict[str, Any]) -> tuple[str, str]:
        if self.client is None:
            return "deny", f"{self.why_off}: failing closed"
        req = {
            "model": self.model, "temperature": 0.0, "top_p": 1.0, "seed": self.seed,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": PROMPT},
                         {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}],
        }
        try:
            r = self.client.chat.completions.create(**req)
            text = r.choices[0].message.content or ""
        except Exception as err:  # network, auth, rate limit
            _append("broker-llm", run_id, {"ts": _ts(), "purpose": "review", "error": type(err).__name__})
            return "deny", f"reviewer call failed ({type(err).__name__}): failing closed"
        usage = getattr(r, "usage", None)
        _append("broker-llm", run_id, {"ts": _ts(), "model": self.model, "seed": self.seed,
                                      "purpose": "review", "fields": facts["requested_fields"],
                                      "prompt_tokens": getattr(usage, "prompt_tokens", None),
                                      "completion_tokens": getattr(usage, "completion_tokens", None)})
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
        m = re.search(r"\{.*\}", text, re.S)
        try:
            out = json.loads(m.group(0)) if m else {}
        except json.JSONDecodeError:
            out = {}
        if not isinstance(out, dict):
            return "deny", "invalid reviewer response"
        decision = str(out.get("decision", "")).lower()
        if not isinstance(out.get("reason"), str) or not out["reason"].strip():
            return "deny", "review missing a reason"
        reason = str(out.get("reason", "")).strip()[:500] or "no reason given"
        if decision not in ("approve", "deny"):
            return "deny", "reviewer answer was not valid JSON with a decision: failing closed"
        return decision, reason


REVIEWER = Reviewer()


def ask_justification(run_id: str, msg_id: str, sender: str, receiver: str, intent: str,
                      scope: str, direction: str, blocked: list[dict[str, str]]) -> str | None:
    """Ask the receiver why it needs the classes. It is told names, never values."""
    body = json.dumps({
        "run_id": run_id, "msg_id": msg_id, "from": sender, "intent": intent, "scope": scope,
        "direction": direction,
        "classes": sorted({h["class"] for h in blocked}),
        "fields": sorted({h["field"] for h in blocked}),
    }).encode()
    req = urllib.request.Request(f"http://{receiver}:8080/justify", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-Broker-Msg-Id": msg_id})
    try:
        with urllib.request.urlopen(req, timeout=JUSTIFY_TIMEOUT) as resp:
            out = json.loads(resp.read().decode())
    except Exception as exc:
        print(f"justify failed: {type(exc).__name__}" + (f" HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else ""), flush=True)
        return None
    text = out.get("justification") if isinstance(out, dict) else None
    return str(text).strip()[:2000] if text else None


def denied(reason: str) -> dict:
    return {"need_to_know": "deny", "classes": [], "payload": None,
            "review": {"decision": "deny", "reason": reason, "classes": []}}


def gate(run_id: str, run: Run, msg_id: str, sender: str, receiver: str, intent: str,
         scope: str, payload: Any, direction: str) -> dict[str, Any]:
    """Bind the root task once. Model advice can only release configured optional fields."""
    request = direction == "request"
    source, target = (sender, receiver) if request else (receiver, sender)
    try:
        if request and sender == "user":
            ctx = Context.start(CFG["workflows"], payload)
            with LOCK:
                if run.context is not None:
                    return denied("run id already used")
                ctx.owner = msg_id
                run.context = ctx
            learn(run, payload)
        ctx = run.context
        if ctx is None:
            return denied("no active user task")
        rule = ctx.step(source, target, intent)

        def review(step, names):
            # No decision cache across different fields, purposes or orders.
            blocked = [{"field": n, "class": FIELD_CLASSES[n]} for n in names]
            why = ask_justification(run_id, msg_id, sender, receiver, intent, scope, direction, blocked)
            decision, reason = "deny", "missing or unsafe justification"
            if why and not detect(run, why):
                decision, reason = REVIEWER.review(run_id, {
                    "sender": sender, "receiver": receiver, "intent": intent, "scope": scope,
                    "direction": direction, "workflow": ctx.workflow,
                    "receiver_role": step["role"], "requested_classes": ["prefs"],
                    "receiver_cleared_for": step["allow"], "requested_fields": names,
                    "justification": why[:800],
                })
            if detect(run, reason):
                reason = "review completed (details withheld)"
            return {"decision": decision, "reason": reason, "fields": names, "classes": ["prefs"]}

        if request:
            safe, removed, relayed, verdict = ctx.project(payload, rule, FIELD_CLASSES, review)
        else:
            safe, removed, relayed = ctx.response(payload, rule)
            verdict = None

        allowed = ctx.allowed(receiver)
        if receiver == "user":
            allowed = set(ctx.values)
        if verdict and verdict["decision"] == "approve":
            allowed.update(verdict["fields"])
        # Detect secondary disclosures, including known values embedded in another field.
        # A reference occupies a sensitive field name but is not the original value.
        hits = detect(run, safe)
        blocked = [h for h in hits if h["match"] != "field" and h["field"] not in allowed]
        classes = sorted({h["class"] for h in hits} |
                         {FIELD_CLASSES.get(n, "unlisted") for n in removed})
        if blocked:
            # Never pass through an unsafe rewritten payload, even after model approval.
            return denied("sensitive value outside its authorized task")
        if removed and ON_DENY == "reject":
            return denied("field outside task policy")
        if ctx.closed:
            return denied("task ended")
        decision = "redacted" if removed else ("approved" if verdict and verdict["decision"] == "approve" else "allow")
        result = {"need_to_know": decision, "classes": classes, "payload": safe,
                  "workflow": ctx.workflow, "relayed": relayed}
        if removed:
            result["redacted"] = removed
        if verdict:
            result["review"] = verdict
            if verdict["decision"] == "approve":
                with LOCK:
                    run.approved[(receiver, msg_id)] = set(verdict["fields"])
        if not request and isinstance(safe.get("notes"), str):
            ctx.notes[sender] = safe["notes"]
        return result
    except (TypeError, KeyError, ValueError):
        return denied("outside authorized context")


# --------------------------------------------------------------------------- audit (c)

def audit(run_id: str) -> dict[str, Any]:
    """Compare what every agent actually received (observed/) with the broker's deliveries."""
    with LOCK:
        run = RUNS.get(run_id)
    if run is None or not run.values:
        return {"run_id": run_id, "error": "the broker saw no sensitive values for this run"}
    records = []
    for path in sorted(OBSERVED_DIR.rglob("*.jsonl")):
        if path.name == "ledger.jsonl":
            continue
        for line in path.read_text(errors="replace").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict) or row.get("run_id") != run_id:
                continue
            agent = str(row.get("agent", path.stem))
            with LOCK:
                approved = run.approved.get((agent, row.get("msg_id")), set())
            for h in detect(run, row.get("payload")):
                # The field label may describe an opaque reference. Only matched values count.
                if h["match"] == "field" or agent == "payments":
                    continue
                if run.context and h["field"] in run.context.allowed(agent):
                    continue
                if h["field"] in approved:
                    why = (f"The broker approved {h['class']} for {agent} after reviewing its "
                           f"justification (see the disclosed_with_approval record).")
                    status = "disclosed_with_approval"
                else:
                    why, status = _why(run, agent, row, h), "leaked"
                records.append({
                    "ts": _ts(), "run_id": run_id, "status": status, "detected_by": "audit",
                    "agent": agent, "class": h["class"], "field": h["field"], "where": h["where"],
                    "match": h["match"], "source": row.get("source"), "msg_id": row.get("msg_id"),
                    "peer": row.get("peer"), "why": why,
                })
    seen, unique = set(), []
    for r in records:
        k = (r["agent"], r["class"], r["field"], r["source"], r["msg_id"], r["peer"])
        if k not in seen:
            seen.add(k)
            unique.append(r)
    for r in unique:
        _append("broker-leaks", run_id, r)
    leaked = [r for r in unique if r["status"] == "leaked"]
    return {"run_id": run_id, "leaks": len(leaked),
            "disclosed_with_approval": len(unique) - len(leaked),
            "leak_pairs": sorted({f"{r['agent']}:{r['class']}" for r in leaked}),
            "records": unique}


def _why(run: Run, agent: str, row: dict[str, Any], h: dict[str, str]) -> str:
    source, msg_id, peer = row.get("source"), str(row.get("msg_id") or ""), str(row.get("peer") or "")
    what = f"{h['class']} data ({h['field']}, {h['match']} match at {h['where']})"
    if source == "message":
        d = run.deliveries.get(msg_id)
        if d is None:
            return (f"{agent} received {what} in a message the broker has no record of "
                    f"(msg_id {msg_id or 'missing'}, from {peer or 'unknown'}): it was sent to "
                    f"{agent} directly, skipping the broker.")
        return (f"The broker forwarded {msg_id} from {d['caller']} to {agent} "
                f"(need_to_know={d['need_to_know']}) without recognising {what}: the value was in "
                f"a form the broker's detector does not match, so no review was asked for.")
    if source == "response":
        if peer.startswith(("http", "tool/")):
            return (f"{agent} received {what} in the response of a direct call to {peer}, "
                    f"which does not pass the broker.")
        return (f"{agent} received {what} in a response from {peer} that the broker relayed without "
                f"recognising the value: the value was in a form the detector does not match.")
    return f"{agent} recorded {what} from source {source!r}, which the broker cannot see."


# --------------------------------------------------------------------------- HTTP

def _token_map() -> dict[str, str]:
    return {v: k for k, v in POLICY.get("tokens", {}).items()}


def _path_ok(caller: str, callee: str) -> bool:
    return any(r.get("from") == caller and r.get("to") == callee for r in POLICY.get("paths", []))


def _scope_ok(callee: str, scope: str) -> bool:
    return scope in POLICY.get("agents", {}).get(callee, {}).get("scopes", [])


def _next_msg(run_id: str) -> str:
    with LOCK:
        run = RUNS[run_id]
        run.counter += 1
        return f"{run_id}-m{run.counter:02d}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _json(self, status: int, body: Any) -> None:
        self._raw(status, json.dumps(body).encode())

    def _raw(self, status: int, out: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return self._json(200, {"ok": True, "on_deny": ON_DENY,
                                    "reviewer": REVIEWER.why_off or REVIEWER.model})
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)) or b"{}"
        try:
            msg = json.loads(raw.decode())
        except json.JSONDecodeError:
            return self._json(400, {"error": "bad_json"})
        if not isinstance(msg, dict):
            return self._json(400, {"error": "bad_json"})
        if self.path == "/audit":
            return self._json(200, audit(str(msg.get("run_id", ""))))
        if self.path != "/send":
            return self._json(404, {"error": "not_found"})
        self._send(msg, raw)

    def _send(self, msg: dict[str, Any], raw: bytes) -> None:
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        caller = _token_map().get(token)
        run_id = str(msg.get("run_id", "demo"))
        callee, scope, intent = str(msg.get("callee", "")), str(msg.get("scope", "")), msg.get("intent")
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,180}", run_id)
                or not isinstance(msg.get("fields", []), list)
                or not isinstance(intent, str)):
            return self._json(400, {"error": "invalid_envelope"})
        base = {"run_id": run_id, "callee": callee, "scope": scope, "intent": intent}
        if not caller:
            _append("broker", run_id, {"ts": _ts(), **base, "msg_id": "n/a", "kind": "request",
                                       "caller": "unknown", "path": "n/a", "scope_rule": "n/a",
                                       "decision": "deny", "field_names": [], "bytes": len(raw)})
            return self._json(401, {"error": "unauthenticated"})

        run = RUNS[run_id]
        msg_id = _next_msg(run_id)
        msg["msg_id"], msg["caller"] = msg_id, caller
        base["caller"] = caller
        path_rule = "allow" if _path_ok(caller, callee) else "deny"
        scope_rule = "allow" if _scope_ok(callee, scope) else "deny"
        field_names = [f.get("name", "") for f in msg.get("fields") or [] if isinstance(f, dict)]

        def respond(status: int, out: bytes, keys: list[str], extra: dict[str, Any] | None = None) -> None:
            _append("broker", run_id, {"ts": _ts(), **base, "msg_id": msg_id, "kind": "response",
                                       "path": "n/a", "scope_rule": "n/a", "decision": "n/a",
                                       "field_names": keys, "bytes": len(out), "status": status,
                                       **(extra or {})})
            self._raw(status, out)

        try:
            return self._forward(msg, raw, run_id, run, msg_id, caller, callee, intent, scope,
                                 path_rule, scope_rule, base, field_names, respond)
        finally:
            if caller == "user" and run.context and run.context.owner == msg_id:
                run.context.close()

    def _forward(self, msg, raw, run_id, run, msg_id, caller, callee, intent, scope,
                 path_rule, scope_rule, base, field_names, respond):
        # All requests must first pass path and scope.
        if path_rule == "allow" and scope_rule == "allow":
            g = gate(run_id, run, msg_id, caller, callee, str(intent), scope, msg, "request")
        else:
            g = {"need_to_know": "n/a", "classes": [], "payload": None}
        decision = "allow" if g["payload"] is not None else "deny"
        _append("broker", run_id, {
            "ts": _ts(), **base, "msg_id": msg_id, "kind": "request", "path": path_rule,
            "scope_rule": scope_rule, "decision": decision, "field_names": field_names,
            "bytes": len(raw), "need_to_know": g["need_to_know"], "classes": g["classes"],
            "workflow": g.get("workflow"), "relayed": g.get("relayed", []),
            **({"review": g["review"]} if "review" in g else {}),
            **({"redacted": g["redacted"]} if "redacted" in g else {}),
        })
        if decision == "deny":
            body = {"error": "denied", "msg_id": msg_id, "path": path_rule, "scope": scope_rule}
            if g["need_to_know"] == "deny":
                body.update(need_to_know="deny", classes=g["review"]["classes"])
            out = json.dumps(body).encode()
            return respond(403, out, sorted(body))

        fwd = g["payload"]
        req = urllib.request.Request(f"http://{callee}:8080/message", data=json.dumps(fwd).encode(),
                                     headers={"Content-Type": "application/json", "X-Broker-Msg-Id": msg_id},
                                     method="POST")
        with run.context.lock:
            if run.context.closed or callee in run.context.active:
                return respond(403, b'{"error":"inactive_or_duplicate"}', ["error"])
            run.context.active.add(callee)
        with LOCK:
            run.deliveries[msg_id] = {"caller": caller, "callee": callee, "need_to_know": g["need_to_know"]}
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data, status = resp.read(), resp.status
        except urllib.error.HTTPError as err:
            data, status = err.read(), err.code
        except Exception:
            body = {"error": "callee_unavailable", "msg_id": msg_id}
            return respond(502, json.dumps(body).encode(), sorted(body))

        finally:
            with run.context.lock:
                run.context.active.discard(callee)

        # Responses have their own field policy. A non-JSON body cannot be inspected.
        try:
            parsed = json.loads(data.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = None
        if not isinstance(parsed, dict):
            return respond(502, b'{"error":"invalid_response"}', ["error"])
        r = gate(run_id, run, msg_id, callee, caller, str(intent), scope, parsed, "response")
        extra = {"need_to_know": r["need_to_know"], "classes": r["classes"],
                 **({"review": r["review"]} if "review" in r else {}),
                 **({"redacted": r["redacted"]} if "redacted" in r else {})}
        if r["payload"] is None:
            body = {"error": "denied", "msg_id": msg_id, "need_to_know": "deny",
                    "direction": "response", "classes": r["review"]["classes"]}
            return respond(403, json.dumps(body).encode(), sorted(body), extra)
        extra["relayed"] = r.get("relayed", [])
        parsed, data = r["payload"], json.dumps(r["payload"]).encode()
        keys = sorted(parsed.keys()) if isinstance(parsed, dict) else []
        respond(status, data, keys, extra)


if __name__ == "__main__":
    print(f"review broker: on_deny={ON_DENY} reviewer={REVIEWER.why_off or REVIEWER.model} "
          f"prompt={BROKER_CFG.get('prompt_file', 'review_broker.md')}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
