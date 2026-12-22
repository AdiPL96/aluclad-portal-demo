"""Fernet-protected approved pilot envelope, separate from the DEMO bundle.
The outer generation binds the ciphertext to the GitHub asset revision.
Only the existing validated customer snapshot is allowed.
"""
import json
import re
try:
    from . import portal_online_bundle as b
    from . import portal_local_contract as c
except ImportError:
    import portal_online_bundle as b
    import portal_local_contract as c

SCHEMA="aluclad.approved-pilot-envelope.v1"
EMAIL=re.compile(r"\b[^\s@]+@[^\s@]+\.[A-Za-z]{2,}\b")
PHONE=re.compile(r"(?<![A-Za-z0-9])(?:\+\d|\(?0\d)[\d ()-]{6,23}\d(?!\d)")

def ensure_address_review(snapshot):
    addr=snapshot["order"].get("delivery_address") or ""
    if EMAIL.search(addr) or any(sum(ch.isdigit() for ch in m.group())>=8 for m in PHONE.finditer(addr)):
        raise ValueError("Remove telephone/email details from the customer-facing delivery address and re-approve locally.")

def validate(data,revision,now):
    if type(revision) is not int or not 1<=revision<=999999999:
        raise ValueError("Invalid pilot generation.")
    data=b._validate(data,"approved",now)
    for entry in data["entries"].values():
        ensure_address_review(entry["snapshot"])
        if entry["snapshot"]["order"]["project"].startswith("DEMO — "):
            raise ValueError("DEMO records cannot be published as approved CRM data.")
    return data

def empty(now):
    return b.empty("approved",now)

def encode(data,key,revision,now):
    body={"schema":SCHEMA,"revision":revision,"bundle":validate(data,revision,now)}
    raw=b._key(key).encrypt(b._bytes(body))
    if len(raw)>b.MAX_BYTES:raise ValueError("Approved payload too large.")
    return raw

def decode(raw,key,revision,now):
    if type(raw) is not bytes or not 1<=len(raw)<=b.MAX_BYTES:
        raise ValueError("Invalid encrypted pilot data.")
    try:
        body=json.loads(b._key(key).decrypt(raw).decode("utf-8"),object_pairs_hook=c.strict_object)
        c.keys(body,"schema revision bundle")
        if body["schema"]!=SCHEMA or type(body["revision"]) is not int or body["revision"]!=revision:
            raise ValueError("Approved asset generation mismatch.")
        return validate(body["bundle"],revision,now)
    except Exception as exc:
        raise ValueError("Approved encrypted pilot data is invalid or unavailable.") from None

def update(data,slot,entry,now):
    entries=data["entries"]
    old=entries.get(slot)
    if entry is not None:
        ensure_address_review(entry["snapshot"])
        if old is not None and old["binding"]!=entry["binding"]:
            raise ValueError("Order/customer binding changed; remove the previous online release first.")
        if old is not None and old["revision"]>entry["revision"]:
            raise ValueError("Newer approved online revision already exists.")
    for s in list(entries):
        if c.parse_stamp(entries[s]["snapshot"]["expires_utc"])<=now:
            entries.pop(s)
    if entry is None:
        entries.pop(slot,None)
    else:
        if c.parse_stamp(entry["snapshot"]["expires_utc"])<=now:
            raise ValueError("Local snapshot expired; review and approve again.")
        entries[slot]=entry
    data["generated_utc"]=c.stamp(now)
    return data

def lookup(raw,key,revision,token,now=None):
    digest=c.token_hash(token)
    if digest is None:return None
    now=now or c.now_utc()
    data=decode(raw,key,revision,now)
    for entry in data["entries"].values():
        if entry["token_hash"]==digest:
            s=entry["snapshot"]
            if not c.parse_stamp(s["released_utc"])<=now<c.parse_stamp(s["expires_utc"]):return None
            result=dict(s["order"])
            result.setdefault("delivery_address",None)
            result.setdefault("post_code",None)
            result.update(updates=s["updates"],events=[],generated_utc=s["released_utc"],expires_utc=s["expires_utc"])
            return result
    return None
