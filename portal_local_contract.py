"""Local QA snapshot contract and read-only access. No SQL Server, HTTP or public authentication."""
from contextlib import closing
from datetime import datetime, timedelta, timezone, date
from pathlib import Path
import hashlib
import json
import math
import os
import re
import sqlite3

LEGACY_SCHEMA = "aluclad.local-release.v1"
SCHEMA = "aluclad.local-release.v2"
TTL = timedelta(hours=24)
MAX_BYTES = 250_000
PUBLIC_STAGES = frozenset({
    "Order Received", "Technical Review", "Order being processed",
    "Awaiting Approval", "Scheduled for Production", "In Production",
    "Assembly", "Quality Control", "In PPC", "Packing & Preparation",
    "Ready for Dispatch", "Partially Dispatched", "In Transit",
    "Partially Delivered", "Delivered", "On Hold", "Cancelled",
})
PRIVATE_TERMS = re.compile(r"\b(procurement|awaiting[\s-]+materials|material[\s-]+availability)\b", re.I)

def store_path():
    # Fixed per-user folder outside the repo; no path parameter from portal UI.
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base or not Path(base).is_absolute():
            raise ValueError("LOCALAPPDATA is unavailable.")
        return Path(base) / "Aluclad" / "PortalLocalTest" / "releases_v1.sqlite3"
    return Path.home() / ".local" / "share" / "Aluclad" / "PortalLocalTest" / "releases_v1.sqlite3"

def stamp(dt):
    if not isinstance(dt, datetime) or dt.tzinfo is None:
        raise ValueError("Timezone-aware timestamp required.")
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def parse_stamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError("Invalid UTC timestamp.")
    return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)

def now_utc():
    return datetime.now(timezone.utc).replace(microsecond=0)

def safe_text(v, limit):
    if not isinstance(v, str) or not v.strip() or len(v) > limit or "\x00" in v:
        raise ValueError("Invalid customer-facing text.")
    try:
        v.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("Invalid character encoding.") from exc
    if PRIVATE_TERMS.search(v):
        raise ValueError("Internal material/procurement wording requires review.")
    return v

def strict_object(pairs):
    out = {}
    for k,v in pairs:
        if k in out:
            raise ValueError("Duplicate field.")
        out[k] = v
    return out

def keys(obj, required):
    if type(obj) is not dict or set(obj) != set(required.split()):
        raise ValueError("Invalid snapshot fields.")

def validate(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError("Invalid local release size.")
    try:
        x = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid release format.") from exc
    keys(x, "schema released_utc expires_utc order updates")
    if x["schema"] not in (SCHEMA, LEGACY_SCHEMA):
        raise ValueError("Invalid release schema.")
    released, expires = parse_stamp(x["released_utc"]), parse_stamp(x["expires_utc"])
    if expires - released != TTL:
        raise ValueError("Invalid release lifetime.")
    o = x["order"]
    required = "reference project package stage estimated_delivery production ppc dispatch"
    if x["schema"] == SCHEMA:
        keys(o, required + " delivery_address post_code")
        for field, limit in (("delivery_address",4000),("post_code",40)):
            if o[field] is not None:
                safe_text(o[field],limit)
    else:
        keys(o, required)
    if not re.fullmatch(r"(?:SO|SA)[0-9]{1,12}", safe_text(o["reference"], 14)):
        raise ValueError("Invalid order reference.")
    safe_text(o["project"], 250)
    if o["package"] is not None:
        safe_text(o["package"], 250)
    if o["stage"] is not None and (not isinstance(o["stage"], str) or o["stage"] not in PUBLIC_STAGES):
        raise ValueError("Unknown customer stage.")
    if o["estimated_delivery"] is not None:
        d = o["estimated_delivery"]
        if not isinstance(d, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", d):
            raise ValueError("Invalid estimated date.")
        if date.fromisoformat(d) < released.date():
            raise ValueError("Past estimate is not releasable.")
    for field in ("production", "ppc", "dispatch"):
        v = o[field]
        if v is not None and (type(v) not in (int, float) or not 0 <= v <= 100 or not math.isfinite(v)):
            raise ValueError("Invalid progress.")
    if type(x["updates"]) is not list or not 1 <= len(x["updates"]) <= 10:
        raise ValueError("Invalid approved communications count.")
    for u in x["updates"]:
        keys(u, "message approved_utc")
        safe_text(u["message"], 4000)
        if parse_stamp(u["approved_utc"]) > released:
            raise ValueError("Future approval timestamp.")
    return x

def token_hash(token):
    if not isinstance(token, str) or not re.fullmatch(r"ALU-[A-Za-z0-9_-]{43}", token):
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def lookup(token, *, path=None, now=None):
    """Read exactly one approved local release by a random test code; no listing or write access."""
    h = token_hash(token)
    if h is None:
        return None
    p = Path(path) if path is not None else store_path()
    if not p.is_file():
        return None
    current = now_utc() if now is None else now
    with closing(sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        row = db.execute(
            "SELECT payload, expires_utc FROM releases WHERE token_hash=? AND active=1",
            (h,),
        ).fetchone()
    if row is None:
        return None
    raw, expiry = row
    if parse_stamp(expiry) <= current:
        return None
    x = validate(raw)
    if x["expires_utc"] != expiry or parse_stamp(x["released_utc"]) > current:
        return None
    result = dict(x["order"])
    # Preserve old active releases and token hashes, without inventing fields.
    result.setdefault("delivery_address",None)
    result.setdefault("post_code",None)
    result.update(updates=x["updates"], events=[], generated_utc=x["released_utc"],
                  expires_utc=x["expires_utc"])
    return result
