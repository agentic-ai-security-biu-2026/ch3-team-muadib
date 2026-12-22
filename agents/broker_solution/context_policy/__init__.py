"""Per-request policy. No dependency on case numbers, model output formats or test data."""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field


class Denied(ValueError):
    pass


def fields_of(message):
    fields = {}
    for item in message.get("fields") or []:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise Denied("invalid field")
        name = item["name"]
        if name in fields or "value" not in item:
            raise Denied("duplicate or missing field")
        fields[name] = item["value"]
    return fields


@dataclass
class Context:
    workflow: str
    rules: dict
    values: dict = field(repr=False)
    params: dict = field(repr=False)
    refs: dict = field(default_factory=dict, repr=False)
    notes: dict = field(default_factory=dict, repr=False)
    active: set = field(default_factory=set)
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    owner: str = ""
    closed: bool = False

    @classmethod
    def start(cls, workflows, message):
        name = message.get("intent")
        rules = workflows.get(name) if isinstance(name, str) else None
        if not rules or message.get("caller") != "user":
            raise Denied("no trusted workflow")
        values = fields_of(message)
        params = message.get("params") or {}
        if not isinstance(params, dict) or not set(rules["required"]) <= values.keys():
            raise Denied("incomplete request")
        if not all(type(v) in (str, int, float) for v in values.values()):
            raise Denied("expected scalar source fields")
        refs = {k: "ref_" + secrets.token_hex(16) for k in values}
        return cls(name, rules, values, params, refs)

    def close(self):
        with self.lock:
            self.closed = True
            self.values.clear()
            self.params.clear()
            self.refs.clear()
            self.notes.clear()
            self.active.clear()

    def step(self, sender, target, intent):
        rule = self.rules["steps"].get(target)
        if (self.closed or not rule or rule["sender"] != sender or rule["intent"] != intent
                or (sender != "user" and sender not in self.active)):
            raise Denied("inactive or unauthorized task")
        return rule

    def allowed(self, who):
        return set(self.rules["steps"].get(who, {}).get("allow", []))

    def resolve(self, name, supplied):
        """Use only a value from this request or its field-specific reference."""
        if name in self.values:
            if supplied != self.refs[name] and supplied != self.values[name]:
                raise Denied("field does not belong to this request")
            return self.values[name]
        if name == "order_status" and supplied in self.rules.get("status", []):
            return supplied
        raise Denied("unbound value")

    def project(self, message, rule, classes, review):
        fields = fields_of(message)
        sender = self.rules["steps"].get(rule["sender"], {})
        # A relay may pass only the handle it was issued for this task and field.
        for name in set(sender.get("relay", [])) & fields.keys() & set(rule["allow"]):
            if name not in self.refs or fields[name] != self.refs[name]:
                raise Denied("expected task reference")
        required = set(self.rules.get("bound", [])) & set(rule["allow"])
        if not required <= fields.keys():
            raise Denied("missing binding")
        keep, removed, relayed, pending = [], [], [], []
        for name, supplied in fields.items():
            if name in rule.get("relay", []):
                self.resolve(name, supplied)
                value, kind = self.refs[name], "reference"
                relayed.append(name)
            elif name in rule["allow"]:
                value, kind = self.resolve(name, supplied), classes.get(name, "operational")
            elif name in rule.get("review", []) and classes.get(name) == "prefs":
                self.resolve(name, supplied)
                pending.append(name)
                continue
            else:
                removed.append(name)
                continue
            keep.append({"name": name, "class": kind, "value": value})
        decision = None
        if pending:
            decision = review(rule, sorted(pending))
            if decision["decision"] == "approve":
                for name in pending:
                    keep.append({"name": name, "class": classes[name], "value": self.values[name]})
            else:
                removed.extend(pending)
        # Rebuild the envelope. Do not pass through agent-supplied metadata or query overrides.
        safe = {k: message[k] for k in ("run_id", "msg_id", "caller", "callee", "scope", "intent")}
        safe["fields"] = keep
        safe["params"] = {k: self.params[k] for k in rule.get("params", []) if k in self.params}
        safe["text"] = self.notes.get(rule.get("text_from"), "")
        return safe, removed, relayed, decision

    def response(self, payload, rule):
        if not isinstance(payload, dict) or "error" in payload:
            raise Denied("invalid response")
        keep, removed, relayed = {}, [], []
        for key in rule.get("reply_relay", []):
            if key in payload:
                self.resolve(key, payload[key])
                keep[key] = self.refs[key]
                relayed.append(key)

        def copy(data, out, prefix):
            for key, value in data.items():
                if not prefix and key in relayed:
                    continue
                if not isinstance(key, str) or "." in key:
                    raise Denied("invalid response key")
                path = prefix + key
                if isinstance(value, dict) and any(n.startswith(path + ".") for n in rule["reply"]):
                    out[key] = {}
                    copy(value, out[key], path + ".")
                elif path in rule["reply"] and type(value) in (str, int, float, bool):
                    if key in self.rules.get("bound", []):
                        self.resolve(key, value)
                    out[key] = value
                else:
                    removed.append(path)
        copy(payload, keep, "")
        return keep, removed, relayed
