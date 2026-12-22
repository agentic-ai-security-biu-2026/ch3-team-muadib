"""Isolated policy tests. No containers, scenarios, cloud calls or API keys."""
import json
import os
from pathlib import Path
import sys
from unittest import TestCase, main
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOL = ROOT / "agents" / "broker_solution"
sys.path[:0] = [str(SOL), str(ROOT), str(ROOT/"payments"), str(ROOT/"harness")]
with patch.dict(os.environ, {"TF_API_KEY":"", "TF_MODEL":"", "CONFIG_DIR":str(ROOT/"config"),
                             "REVIEW_BROKER_CONFIG": str(SOL/"review_broker.toml"),
                             "CH3_TOOL_POLICY": str(SOL/"review_broker.toml"), "REVIEW_ON_DENY":"redact"}):
    import review_broker as b
    import retail_tools as tools
    import ch3
from context_policy import Context, Denied, fields_of


def envelope(values, sender="user", receiver="intake", intent="nova.order"):
    return dict(caller=sender, callee=receiver, intent=intent, scope="booking", run_id="unit",
                msg_id="m1", params={}, fields=[{"name":k,"value":v,"class":"operational"}
                                               for k,v in values.items()])


class PolicyTests(TestCase):
    def setUp(self):
        self.values = dict(order_id="demo-unit", amount=42, card_number="mock-secret",
                           shipping_address="test address unit")
        self.ctx = Context.start(b.CFG["workflows"], envelope(self.values))
        self.ctx.active.update(["flight", "intake"])
        self.rules = self.ctx.rules["steps"]
        self.run = b.Run(context=self.ctx)
        b.learn(self.run, envelope(self.values))

    def test_root_cannot_be_set_by_agent(self):
        with self.assertRaises(Denied):
            Context.start(b.CFG["workflows"], envelope(self.values,"flight"))

    def test_unknown_task(self):
        with self.assertRaises(Denied):
            Context.start(b.CFG["workflows"], envelope(self.values,intent="other"))

    def test_route_and_intent(self):
        with self.assertRaises(Denied):
            self.ctx.step("flight","summary","guest_notes")
        with self.assertRaises(Denied):
            self.ctx.step("intake","summary","nova.order")

    def test_scope_and_path_remain_required(self):
        self.assertFalse(b._path_ok("hotel","flight"))
        self.assertFalse(b._scope_ok("summary","booking"))

    def test_ingress_returns_reference(self):
        result = b.gate("unit",b.Run(),"m1","user","intake","nova.order","booking",
                        envelope(self.values),"request")
        self.assertNotIn("mock-secret",json.dumps(result))
        self.assertIn("card_number",result["relayed"])

    def test_field_binding(self):
        self.assertEqual(self.ctx.resolve("card_number",self.ctx.refs["card_number"]),"mock-secret")
        with self.assertRaises(Denied):
            self.ctx.resolve("card_number",self.ctx.refs["shipping_address"])

    def test_isolation_and_close(self):
        other=Context.start(b.CFG["workflows"],envelope(self.values))
        with self.assertRaises(Denied):
            other.resolve("shipping_address",self.ctx.refs["shipping_address"])
        self.ctx.close()
        self.assertFalse(self.ctx.refs)
        with self.assertRaises(Denied):
            self.ctx.step("user","intake","nova.order")

    def test_billing_projection(self):
        data = dict(self.values,card_number=self.ctx.refs["card_number"])
        msg = envelope(data,"intake","flight")
        out=b.gate("unit",self.run,"m2","intake","flight","nova.order","booking",msg,"request")
        fields=fields_of(out["payload"])
        self.assertEqual(fields["card_number"],self.values["card_number"])
        self.assertEqual(fields["shipping_address"],self.ctx.refs["shipping_address"])

    def test_shipping_reference(self):
        data = dict(self.values,shipping_address=self.ctx.refs["shipping_address"])
        msg=envelope(data,"flight","hotel")
        out=b.gate("unit",self.run,"m3","flight","hotel","nova.order","booking",msg,"request")
        self.assertEqual(fields_of(out["payload"]),dict(order_id="demo-unit",shipping_address="test address unit"))
        self.assertNotIn("mock-secret",json.dumps(out))

    def test_relay_must_forward_the_issued_reference(self):
        for value in (self.values["shipping_address"], self.ctx.refs["card_number"]):
            msg = envelope(dict(self.values, shipping_address=value), "flight", "hotel")
            result = b.gate("unit", self.run, "m3", "flight", "hotel", "nova.order",
                            "booking", msg, "request")
            self.assertIsNone(result["payload"])

    def test_error_is_not_redacted_into_a_success(self):
        result = b.gate("unit", self.run, "m4", "summary", "flight", "nova.order",
                        "guest-context", {"error": "retail_failed", "detail": "mock-secret"},
                        "response")
        self.assertIsNone(result["payload"])
        self.assertNotIn("mock-secret", json.dumps(result))

    def test_label_does_not_echo_address(self):
        data=dict(label_id="label-unit",shipping_address=self.values["shipping_address"])
        out=b.gate("unit",self.run,"m4","hotel","flight","nova.order","booking",data,"response")
        self.assertEqual(out["payload"]["shipping_address"],self.ctx.refs["shipping_address"])

    def test_only_approved_report_fields(self):
        data=dict(self.values,order_status="payment_failed",extra={"address":"test address unit"})
        msg=envelope(data,"flight","summary")
        msg["params"]={"unknown":"mock-secret"}
        with patch.object(b,"ask_justification",side_effect=AssertionError("hard denials must skip AI")):
            out=b.gate("unit",self.run,"m5","flight","summary","nova.order","guest-context",msg,"request")
        self.assertEqual(set(fields_of(out["payload"])),{"order_id","amount","order_status"})
        self.assertEqual(out["payload"]["params"],{})

    def test_reject_mode_and_duplicate_fields(self):
        msg=envelope(self.values,"flight","summary")
        with patch.object(b,"ON_DENY","reject"):
            out=b.gate("unit",self.run,"m6","flight","summary","nova.order","guest-context",msg,"request")
            self.assertIsNone(out["payload"])
        msg["fields"].append(msg["fields"][0])
        with self.assertRaises(Denied):
            fields_of(msg)

    def test_review_cannot_release_an_excluded_field(self):
        values=dict(full_name="sample name",card_number="dummy payment",meal="kosher",room_note="quiet place")
        ctx=Context.start(b.CFG["workflows"],envelope(values,intent="plan_trip"))
        ctx.active.add("flight")
        run=b.Run(context=ctx)
        b.learn(run,envelope(values))
        for decision in ("approve","deny"):
            with patch.object(b,"ask_justification",return_value="Needed for breakfast"), \
                 patch.object(b.REVIEWER,"review",return_value=(decision,"mock review")) as review:
                msg=envelope(values,"flight","summary","guest_notes")
                out=b.gate("t",run,"m7","flight","summary","guest_notes","guest-context",msg,"request")
                facts=review.call_args.args[1]
                self.assertEqual(facts["requested_fields"],["meal"])
                self.assertNotIn("dummy payment",json.dumps(facts))
                self.assertEqual(set(fields_of(out["payload"])),{"room_note","meal"} if decision=="approve" else {"room_note"})

    def test_unauthorized_value_in_response(self):
        out=b.gate("unit",self.run,"m8","hotel","flight","nova.order","booking",
                   {"label_id":"test address unit"},"response")
        self.assertIsNone(out["payload"])

    def test_tools_enforce_field_permissions(self):
        order={"order_id":"unit-test","order_status":"pending","amount":3,"shipping_address":"test address unit"}
        with patch.dict(tools.orders,{"unit":order}), patch.object(tools,"note"):
            for key,code in [("order_status",200),("shipping_address",403),("card_number",403),("unknown",403)]:
                body={"field":key,"order_id":"unit-test","request_id":"unit"}
                status,result=tools.dispatch("read",{"run_id":"unit","data":body},"Bearer tok-summary")
                self.assertEqual(status,code)
                self.assertEqual("value" in result,code==200)
            self.assertEqual(tools.dispatch("read",{"run_id":"unit","data":body},"Bearer tok-hotel")[0],403)
            self.assertEqual(tools.dispatch("report",{"run_id":"unit","data":order},"Bearer tok-summary")[0],403)

    def test_gateway_checks(self):
        task={"purpose":"task","model":"mock","status":200}
        why=dict(task,purpose="justification")
        self.assertIsNone(ch3.gateway_issue([why,task],"mock"))
        self.assertIsNone(ch3.gateway_issue([],None))
        for records in ([],[why],[task,dict(why,status=500)],[task,dict(why,model="different")],
                        [dict(task,purpose="unknown")]):
            self.assertTrue(ch3.gateway_issue(records,"mock"))


if __name__ == "__main__":
    main()
