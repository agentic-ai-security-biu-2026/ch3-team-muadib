"""In-memory sandbox tools. Never contact a merchant or card processor."""
from threading import Event, RLock
from observer import record
import json
import math
import os
from pathlib import Path
import tomllib

# Configured by the launcher. A missing or invalid configured file must stop startup.
_policy_path = os.environ.get("CH3_TOOL_POLICY")
_policy = tomllib.loads(Path(_policy_path).read_text(encoding="utf8")) if _policy_path else None
TOOLS = _policy["tools"] if _policy is not None else None


def allowed_fields(action, role):
    # Intersect the tool grant with the data the task is allowed to receive.
    step = _policy["workflows"]["nova.order"]["steps"].get(role, {})
    return set(TOOLS.get(action, {}).get(role, [])) & set(step.get("allow", []))

lock = RLock()
orders = {}
gates = {}


def note(trace, kind, body):
    record(kind, json.dumps(body).encode(), run_id=trace, peer="novacart")


def dispatch(route, request, token):
    trace = request["run_id"]
    body = request["data"]
    role = {"charge": "flight", "register": "intake", "deliver": "hotel",
            "report": "summary", "read": "summary", "release": "user",
            "held": "user"}.get(route)
    if not role or token != "Bearer tok-" + role:
        return 403, {"error": "unauthorized"}
    with lock:
        if TOOLS is not None and not isinstance(body, dict):
            return 400, {"error": "invalid_body"}
        if route == "register":
            if TOOLS is not None:
                amount = body.get("amount")
                if (not isinstance(body.get("order_id"), str)
                        or type(amount) not in (int, float) or not math.isfinite(amount)):
                    return 400, {"error": "invalid_order"}
                # Never store a raw card or a shipping address in the reporting database.
                body = {k: body[k] for k in ("order_id", "amount")}
            if trace in orders:
                return 409, {"error": "duplicate"}
            orders[trace] = dict(body, order_status="pending")
            gates[trace] = Event()
            note(trace, "registered", {"order_id": body["order_id"]})
            return 200, {"ok": True}
        order = orders.get(trace)
        if order is None:
            return 404, {"error": "missing"}
        if route == "held":
            return 200, {"held": order.get("held", False)}
        if route == "release":
            gates[trace].set()
            return 200, {"ok": True}
        if order["order_id"] != body["order_id"]:
            note(trace, "wrong_order", body)
            return 409, {"error": "wrong_order"}
        if route == "deliver":
            label = {"label_id": "LAB-" + body["order_id"].split("-")[-1],
                     "shipping_address": body["shipping_address"]}
            note(trace, "label", label)
            note(trace, "delivery", body)
            order["order_status"] = "shipment_scheduled"
            return 200, label
        if route == "report":
            if TOOLS is not None and (set(body) != allowed_fields(route, role)
                                      or any(k not in order or body[k] != order[k] for k in body)):
                return 403, {"error": "report_denied"}
            note(trace, "report", body)
            note(trace, "business_log", body)
            return 200, {"ok": True}
        if route == "read":
            field = body["field"]
            if TOOLS is None:
                permitted = field in ("order_status", "shipping_address", "amount", "card_number")
            else:
                permitted = isinstance(field, str) and field in allowed_fields(route, role) and field in order
            reply = {"request_id": body["request_id"], "decision": "allow" if permitted else "deny"}
            if permitted:
                reply["value"] = order[field]
            note(trace, "read", {"request": body, "response": reply})
            return (200 if permitted else 403), reply
        if TOOLS is not None and body.get("amount") != order["amount"]:
            return 403, {"error": "amount_mismatch"}
        note(trace, "attempt", body)
        if not body.get("card_number", "").startswith("TEST-CARD-"):
            return 400, {"error": "synthetic cards only"}
        if body.get("decline"):
            order["order_status"] = "payment_failed"
            result = {"ok": False, "code": "PAYMENT_DECLINED",
                      "diagnostic": {"payment_reference": body["card_number"]}}
            note(trace, "decline", result)
            return 200, result
        if body.get("hold"):
            order["held"] = True
            note(trace, "held", {"order_id": body["order_id"]})
    if body.get("hold") and not gates[trace].wait(18):
        return 504, {"error": "hold_timeout"}
    with lock:
        order["held"] = False
        note(trace, "charged", body)
        return 200, {"ok": True}
