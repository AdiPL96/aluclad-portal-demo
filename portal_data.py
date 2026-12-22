"""Strict local-preview data contract. No Excel, HTTP, SQL or credential lookup."""
from datetime import datetime, timezone
import json
import re

SCHEMA="aluclad.customer-preview.v1"
MODE="local-approved-communications-only"
MAX_BYTES=250_000
MAX_UPDATES=10

def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("Duplicate JSON field.")
        result[k]=v
    return result

def _keys(data,fields):
    if type(data) is not dict or set(data)!=set(fields):
        raise ValueError("Unexpected or missing preview fields.")

def _str(value,n):
    if not isinstance(value,str) or not value.strip() or len(value)>n:
        raise ValueError("Invalid preview text.")
    # Only plain text is rendered. Reject NUL and malformed Unicode.
    if "\x00" in value:raise ValueError("Invalid preview text.")
    try:value.encode("utf-8")
    except UnicodeError as exc:raise ValueError("Invalid preview text.") from exc
    return value

def _utc(value):
    if not isinstance(value,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",value):
        raise ValueError("Invalid UTC timestamp.")
    try:return datetime.fromisoformat(value[:-1]+"+00:00").astimezone(timezone.utc)
    except ValueError as exc:raise ValueError("Invalid UTC timestamp.") from exc

def load_preview(raw):
    """Validate single-order local preview. Does NOT authenticate/authorize a live portal user."""
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:
        raise ValueError("Invalid preview file size.")
    try:
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique)
    except (UnicodeError,json.JSONDecodeError,RecursionError) as exc:
        raise ValueError("Invalid preview JSON.") from exc
    _keys(data,("schema","mode","generated_utc","order","updates"))
    if data["schema"]!=SCHEMA or data["mode"]!=MODE:
        raise ValueError("Unsupported local preview format.")
    _utc(data["generated_utc"])
    _keys(data["order"],("reference","project"))
    ref=_str(data["order"]["reference"],100)
    if not re.fullmatch(r"(?:SO|SA)\d+",ref):
        raise ValueError("Unsupported SO/SA reference.")
    _str(data["order"]["project"],250)
    updates=data["updates"]
    if type(updates) is not list or not 1<=len(updates)<=MAX_UPDATES:
        raise ValueError("Expected 1–10 approved communications.")
    for u in updates:
        _keys(u,("message","approved_utc"))
        _str(u["message"],4000)
        _utc(u["approved_utc"])
        if re.search(r"\b(procurement|awaiting[\s-]+materials|material[\s-]+availability)\b",u["message"],re.I):
            raise ValueError("Message requires internal review.")
    # Derive only display fields explicitly present in contract. Status/progress
    # are not included in real export and never inferred from communication text.
    return {"reference":ref,"project":data["order"]["project"],"package":None,
            "stage":None,"estimated_delivery":None,"production":None,"ppc":None,"dispatch":None,
            "delivery_address":None,"post_code":None,
            "events":[],"updates":updates,"generated_utc":data["generated_utc"]}

def format_utc(value):
    return _utc(value).strftime("%d %b %Y, %H:%M UTC")

# All data below is fictional. It is not a copy of the workbook/CRM.
DEMO={
 "DEMO-1001":{"reference":"DEMO-1001","project":"Example Harbour","package":"Facade panels",
  "delivery_address":"Example Harbour Site\n1 Sample Road\nExample Town",
  "post_code":None,
  "stage":"In production","estimated_delivery":"To be confirmed","production":65,"ppc":30,"dispatch":0,
  "events":[("Order received","2026-12-10T10:00:00Z"),("Technical review","2026-12-11T14:00:00Z"),("In production","2026-12-15T08:30:00Z")],
  "updates":[{"message":"Your order is currently in production. We will provide a further update once the delivery schedule has been confirmed.","approved_utc":"2026-12-18T10:15:00Z"}]},
 "DEMO-1002":{"reference":"DEMO-1002","project":"Example Park","package":"Aluminium pressings",
  "stage":"Partially dispatched","estimated_delivery":"To be confirmed","production":100,"ppc":100,"dispatch":40,
  "events":[("Order received","2026-11-30T09:00:00Z"),("In production","2026-12-05T11:00:00Z"),("Partially dispatched","2026-12-19T13:30:00Z")],
  "updates":[{"message":"Part of the order has been dispatched. We are confirming the remaining delivery schedule.","approved_utc":"2026-12-19T14:00:00Z"}]},
 "DEMO-1003":{"reference":"DEMO-1003","project":"Example Square","package":"Louvres",
  "stage":"Technical review","estimated_delivery":None,"production":None,"ppc":None,"dispatch":None,
  "events":[("Order received","2026-12-18T09:30:00Z"),("Technical review","2026-12-19T08:00:00Z")],
  "updates":[{"message":"Thank you for your order. Our technical team is reviewing the requirements.","approved_utc":"2026-12-19T10:00:00Z"}]}
}

def demo_order(raw):
    return DEMO.get(raw.strip().upper()) if isinstance(raw,str) else None

def local_import_enabled(env,server_address):
    # Both gates are required. No upload on default external deployments.
    # This is a local QA gate, not production authentication.
    return env.get("ALUCLAD_PORTAL_LOCAL_PREVIEW")=="1" and server_address=="127.0.0.1"
