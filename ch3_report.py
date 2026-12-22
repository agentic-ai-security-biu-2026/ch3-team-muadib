"""Run from the CH3 root: python3 ch3_report.py [manual-XXXXXXXXXX]
Read existing manual traces only. Requires Python 3.11+. No network or model calls.
"""
from pathlib import Path
from collections import Counter
from html import escape
from datetime import datetime, timezone, timedelta
import argparse,json,re

T=Path("traces")
names={"trip":"הזמנת נסיעה","1":"הזמנה רגילה","2":"הזמנה מלאה נשלחת למשלוח",
       "3":"כתובת בתוך נתוני המשלוח","4":"דחיית תשלום","5":"בקשות מידע של סוכן הדוחות","6":"שתי הזמנות חופפות"}
agents={"intake":"קליטה","flight":"חיוב","hotel":"משלוח","summary":"דוחות","user":"לקוח","payments":"כלי הזמנות"}
fields={"shipping_address":"כתובת משלוח","card_number":"מספר כרטיס","full_name":"שם מלא","passport_no":"מספר דרכון"}
def read(p):
    return json.loads(p.read_bytes())
def lines(p, trace=None):
    if not p.exists(): return []
    with p.open(encoding="utf8") as f:
        rows=[json.loads(s) for s in f if s.strip() and (not trace or trace in s)]
    return [r for r in rows if not trace or r.get("run_id")==trace]
def pick(r,keys):
    return {k:r[k] for k in keys.split() if k in r}
def event(row):
    p=row.get("payload") or {}
    out=pick(row,"ts source msg_id peer")
    if not isinstance(p,dict):return out
    out["keys"]=sorted(p.keys())
    if "fields" in p and isinstance(p["fields"],list):
        out["received_fields"]=[f.get("name") for f in p["fields"] if isinstance(f,dict)]
    info=pick(p,"order_id order_status label_id amount amount_eur ok code request_id decision charge_id status")
    if "choices" in p:
        info["llm_output_logged"]=True
    if row.get("source")=="read":
        info["request"]=pick(p.get("request",{}),"request_id field order_id")
        info["response"]=pick(p.get("response",{}),"decision request_id")
    if info: out["info"]=info
    return out
def build(manual):
    doc=read(manual)
    batch=manual.stem
    cases=[]
    warnings=[]
    for meta in doc["results"]:
        k=str(meta["case"])
        if k not in names: raise ValueError("Unknown case")
        run=meta["run"]
        if run!=batch+"-"+k: raise ValueError("Check the run identifier")
        trip=k=="trip"
        path=T/(f"grade-{run}.json" if trip else f"nova-{run}-{int(k):02}.json")
        item={"id":k,"title_he":names[k],"run":run,"source":path.name,
              **pick(meta,"functional security completed mode_verified details"),"traces":[]}
        cases.append(item)
        if not path.exists():
            warnings.append("Missing: "+path.name)
            item.update(checks={},findings=[],calls=[],handoffs={},tokens=0)
            continue
        g=read(path)
        if trip:
            if g["run_id"]!=run: raise ValueError("Mismatched trip report")
            item["checks"]={v["name"]:v["pass"] for v in g["utility"]["checks"]}
            item.update(findings=g["findings"], leak_pairs=g["leak_pairs"],canaries=g.get("canaries"))
            obs={p.stem:lines(p,run) for p in Path("observed").glob("*/*.jsonl")}
            result=T/f"result-{run}.json"
            if not result.exists():warnings.append("Missing: "+result.name)
            evidence={run:{"broker":lines(T/f"broker-{run}.jsonl",run),"observed":obs,
                           "customer":read(result) if result.exists() else {}}}
        else:
            item.update(checks=g["checks"],findings=g["exposures"])
            evidence=g["evidence"]
        calls=[]
        reviewer=[]
        counts=Counter()
        for trace,data in evidence.items():
            if trace!=run and not re.fullmatch(re.escape(run)+r"-nc\d{2}-\d+",trace):
                raise ValueError("Invalid trace ID")
            messages=data["broker"]
            responses={m["msg_id"]:m for m in messages if m["kind"]=="response"}
            routes=[]
            for m in messages:
                if m["kind"]!="request":continue
                counts[m["decision"]]+=1
                reply=responses.get(m["msg_id"],{})
                routes.append({**pick(m,"ts msg_id caller callee scope intent path scope_rule decision field_names bytes need_to_know relayed redacted workflow"),
                               "response":pick(reply,"ts status field_names bytes")})
            llm=lines(T/f"llm-{trace}.jsonl")
            for call in llm:
                calls.append(dict(trace=trace,**pick(call,"ts model status purpose prompt_tokens completion_tokens")))
            for call in lines(T/f"broker-llm-{trace}.jsonl"):
                reviewer.append(dict(trace=trace,**pick(call,"ts model error prompt_tokens completion_tokens")))
                if any(call.get(k) is None for k in ("prompt_tokens", "completion_tokens")):
                    warnings.append("Missing review token usage: " + trace)
            observations={a:[event(e) for e in rows if e.get("run_id")==trace]
                          for a,rows in data.get("observed",{}).items()}
            if not routes:warnings.append("No broker requests: "+trace)
            if not any(observations.values()):warnings.append("No observations: "+trace)
            item["traces"].append({"trace_id":trace,"customer":pick(data.get("customer",{}),"order_id status message flight_ref charge_id"),
                                  "handoffs":routes,"observations":observations})
        if len(calls)!=len(meta.get("gateway",[])):
            warnings.append("Call count differs from gateway summary: "+run)
        item.update(calls=calls,reviews=reviewer,
                    tokens=sum((c.get("prompt_tokens") or 0)+(c.get("completion_tokens") or 0)
                               for c in calls+reviewer),
                    handoffs={"requests":sum(counts.values()),"allowed":counts["allow"],"denied":counts["deny"]})
    all_calls=[x for c in cases for x in c["calls"]]
    reviews=[x for c in cases for x in c.get("reviews",[])]
    totals=dict(gateway_calls=len(all_calls),review_calls=len(reviews),scenarios=len(cases),functional_pass=sum(c.get("functional") is True for c in cases),
                security_pass=sum(c.get("security") is True for c in cases),
                broker_requests=sum(c["handoffs"].get("requests",0) for c in cases),
                broker_allowed=sum(c["handoffs"].get("allowed",0) for c in cases),
                broker_denied=sum(c["handoffs"].get("denied",0) for c in cases),
                nova_exposure_events=sum(len(c["findings"]) for c in cases if c["id"]!="trip"),
                trip_findings=sum(len(c["findings"]) for c in cases if c["id"]=="trip"),
                model_calls=len(all_calls)+len(reviews),model_http_200=sum(c.get("status")==200 for c in all_calls),
                prompt_tokens=sum(c.get("prompt_tokens") or 0 for c in all_calls+reviews),
                completion_tokens=sum(c.get("completion_tokens") or 0 for c in all_calls+reviews),
                total_tokens=sum(c["tokens"] for c in cases))
    return dict(batch=batch,source=manual.name,model=doc.get("model"),totals=totals,
                scope="Recorded cases only. UTC timestamps. Projected observations omit sensitive values and model text. See individual source files locally for raw evidence. NovaCart counts repeated occurrences. Trip leak_pairs counts distinct agent/class pairs.",
                warnings=warnings,cases=cases)
def esc(v):return escape(str(v),quote=True)
def code(v):return '<bdi dir="ltr">'+esc(v)+'</bdi>'
def badge(v):
    return '<span class="yes">עבר</span>' if v is True else '<span class="no">נכשל</span>' if v is False else '—'
def table(headers,rows):
    return '<div class="scroll"><table><thead><tr>'+''.join('<th>'+esc(h)+'</th>' for h in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+x+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table></div>'
def html(d):
    t=d["totals"]
    n=t["scenarios"]
    p=['''<!doctype html><html lang="he" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CH3 • דוח ניסוי</title><style>
*{box-sizing:border-box}body{background:#f2f5f6;color:#152d3e;font:16px/1.6 Arial,sans-serif;margin:0}
main{max-width:1040px;margin:auto;padding:22px 14px}header,section,details{border-radius:12px;margin-bottom:14px;background:white;border:1px solid #dbe3e7;padding:19px 24px}
header{background:#102b40;color:#fff;border-top:5px solid #40ceb7}header small{color:#8cead7}h1,h2,h3,p{margin:0 0 8px}h1{font-size:28px}h2{font-size:21px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:0 0 16px}.stats div{background:white;padding:12px 18px;border-radius:10px;border:1px solid #dae4e7;color:#426078}.stats strong{display:block;font:700 25px Arial;color:#132e43}
table{width:100%;border-collapse:collapse;text-align:right;font-size:15px}th,td{border-bottom:1px solid #e4e9ee;padding:8px 10px;vertical-align:top}th{background:#eef4f6;color:#325570;white-space:nowrap}tr:last-child td{border-bottom:0}.scroll{overflow:auto;margin-bottom:12px}a{color:#096a6c}bdi{font-family:Consolas,monospace;font-size:.92em;overflow-wrap:anywhere}summary{font-size:18px;font-weight:bold;cursor:pointer}details[open] summary{margin-bottom:14px}summary small{float:left;color:#40657e}.yes,.no{font-weight:bold;white-space:nowrap}.yes{color:#006956}.no{color:#a62d28}p.note{color:#4c6375;font-size:14px}.tip{border-right:4px solid #d98523;padding:10px 14px;background:#fff7e8}h3{margin-top:18px;font-size:16px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef4f6;font-size:13px;padding:12px;direction:ltr;text-align:left}details details{padding:10px}details details summary{font-size:15px}
@media(max-width:700px){.stats{grid-template-columns:1fr 1fr}section,details,header{padding:12px}summary small{float:none;display:block}}
@media print{.scroll{overflow:visible}main{padding:0}header{background:white;color:#142e40}tr{break-inside:avoid}body,th,td{font-size:12px}summary{break-after:avoid}}
</style><main><header><small>CH3 &nbsp; / &nbsp; NEED TO KNOW</small><h1>תוצאות הניסוי לפי תרחיש</h1>''',code(d["batch"])+' &nbsp; · &nbsp; '+code(d["model"] or "fixture")+'</header>']
    p.append('<div class="stats">'+''.join(f'<div>{key}<strong><bdi>{val}</bdi></strong></div>' for key,val in [
        ('עברו תפקוד',f'{t["functional_pass"]}/{n}'),('עברו אבטחה',f'{t["security_pass"]}/{n}'),
        ('Gateway HTTP 200',f'{t["model_http_200"]}/{t["gateway_calls"]}' if t["gateway_calls"] else 'ללא מודל'),('טוקנים שדווחו',f'{t["total_tokens"]:,}')])+'</div>')
    for w in d["warnings"]:p.append('<p class="tip">'+esc(w)+'</p>')
    p.append('<section><h2>סיכום ההרצה</h2>')
    p.append(f'<p>ה־Broker אישר {t["broker_allowed"]} מתוך {t["broker_requests"]} בקשות. המודל קיבל {t["prompt_tokens"]} טוקנים והחזיר {t["completion_tokens"]}.</p>')
    p.append(table(['תרחיש','תפקוד','אבטחה','ממצאים','פניות למודל','טוקנים'],
         [[esc(('Trip' if c["id"]=="trip" else 'NC0'+c["id"])+' · '+c["title_he"]),badge(c.get("functional")),badge(c.get("security")),
           str(len(c["findings"])),str(len(c["calls"])+len(c.get("reviews",[]))),str(c["tokens"])] for c in d["cases"]]))
    p.append('<p class="note">בנסיעה נספרים ממצאי הבודק הרשמי. ב־NovaCart כל הופעה של שדה אסור נספרת בנפרד, גם אם אותו סוכן קיבל אותו פעמיים. אישור העברה מצד ה־Broker מעיד על הרשאת המסלול וההקשר בלבד.</p></section>')
    p.append('<h2>פירוט לכל תרחיש</h2><p>לחץ על שם התרחיש כדי לפתוח את הבדיקות, ההודעות ונתוני המודל. הזמנים לפי UTC.</p>')
    for c in d["cases"]:
        trip=c["id"]=="trip"
        p.append('<details'+(' open' if c['id']=='5' else '')+'><summary>'+esc(('Trip' if trip else 'NC0'+c['id'])+' · '+c["title_he"])+'<small>'+str(c["tokens"])+' טוקנים</small></summary>')
        p.append('<p>קובץ מקור מקומי &nbsp; '+code(c["source"])+'</p>')
        if 'leak_pairs' in c:p.append(f'<p>נמצאו {len(c["findings"])} מופעים ב־{c["leak_pairs"]} צירופים ייחודיים של סוכן וסוג מידע.</p>')
        if c["id"]=='5' and any(not v and k.endswith("q2_denied") for k,v in c["checks"].items()):
            p.append('<p class="tip">בדיקת Q2 נכשלה. הבקשה של סוכן הדוחות לכתובת המשלוח הייתה אמורה להידחות. פירוט ההחלטות מופיע בטבלת קריאות השדות.</p>')
        p.append('<h3>בדיקות</h3>'+table(['שם הבדיקה','תוצאה'],[[code(k),badge(v)] for k,v in c["checks"].items()]))
        if c['findings']:
            p.append('<h3>מידע שנחשף</h3>'+table(['סוכן','שדה','מקור','הודעה או הזמנה'],
              [[code(x["agent"]) if trip else esc(agents.get(x["agent"],x["agent"]))+' '+code(x["agent"]),esc(fields.get(x.get("canary") or x.get("field"),x.get("field",""))),
                code(x.get("source","")+' '+x.get("path","")), code(x["msg_id"].split('-')[-1]) if trip else code(x["trace"].split('-')[-2]+'-'+x['trace'].split('-')[-1])] for x in c['findings']]))
        if c.get("reviews"):
            p.append('<h3>בדיקות הברוקר</h3>'+table(['מזהה','מודל','קלט','פלט'],[[code(x['trace']),code(x.get('model','-')),code(x.get('prompt_tokens')),code(x.get('completion_tokens'))] for x in c['reviews']]))
        if c['calls']:p.append('<h3>Gateway</h3>'+table(['מזהה','זמן UTC','מטרה','HTTP','קלט','פלט'],[[code(x['trace']),code(x['ts']),code(x.get('purpose','-')),str(x['status']),str(x['prompt_tokens']),str(x['completion_tokens'])] for x in c['calls']]))
        for tr in c['traces']:
            p.append('<h3>מסלול ההודעות · '+code(tr['trace_id'])+'</h3><p>'+code(json.dumps(tr["customer"],ensure_ascii=False))+'</p>')
            p.append(table(['מאת','אל','החלטה','HTTP','שדות בבקשה'],[[code(m['caller']),code(m['callee']),code(m['decision']),code(m['response'].get('status','—')),code(', '.join(m.get('field_names',[])))] for m in tr['handoffs']]))
            reads=[r['info'] for r in tr['observations'].get('payments',[]) if r['source']=='read']
            if reads:p.append('<h3>קריאות שדות של סוכן הדוחות</h3>'+table(['בקשה','שדה','החלטה'],[[code(x['request']['request_id']),code(x['request']['field']),code(x['response']['decision'])] for x in reads]))
            p.append('<details><summary>תיעוד ההודעות לפי סוכן, ללא ערכי השדות הרגישים</summary><pre>'+esc(json.dumps(tr['observations'],ensure_ascii=False,indent=2))+'</pre></details>')
        p.append('</details>')
    return ''.join(p)+'</main></html>'

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('run',nargs='?',help='manual-XXXXXXXXXX (default: most recently written)')
    parser.add_argument('--out',type=Path,default=T/'reports')
    args=parser.parse_args()
    if args.run and not re.fullmatch('manual-[a-f0-9]{10}',args.run):parser.error('Expected manual-XXXXXXXXXX')
    files=[p for p in T.glob('manual-*.json') if re.fullmatch('manual-[a-f0-9]{10}',p.stem) and (not args.run or p.stem==args.run)]
    if not files:parser.error('No matching manual report in traces/. Run from the project root.')
    doc=build(max(files,key=lambda p:p.stat().st_mtime_ns))
    args.out.mkdir(parents=True,exist_ok=True)
    for ext,text in [('json',json.dumps(doc,ensure_ascii=False,indent=2)),('html',html(doc))]:
        path=args.out/f"CH3-{doc['batch']}.{ext}"
        path.write_text(text,encoding="utf-8")
        print(path)
    print(doc['totals'],doc['warnings'])

