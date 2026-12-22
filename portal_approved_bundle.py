"""Fernet-protected approved pilot envelope, separate from the DEMO bundle.
The outer generation binds the ciphertext to the GitHub asset revision.
Only the existing validated customer snapshot is allowed.
"""
import json
import re
from datetime import timedelta
try:
    from . import portal_online_bundle as b
    from . import portal_local_contract as c
except ImportError:
    import portal_online_bundle as b
    import portal_local_contract as c

LEGACY_SCHEMA="aluclad.approved-pilot-envelope.v1"
SCHEMA="aluclad.approved-pilot-envelope.v2"
ALL_APPROVED="ALL_APPROVED"
ACCESS_DAYS=(1,7,30)
def valid_scope(scope):
    return isinstance(scope,str) and (scope==ALL_APPROVED or re.fullmatch(r"(?:SO|SA)[0-9]{1,12}",scope) is not None)

def scope_allows(scope,reference):
    return valid_scope(scope) and isinstance(reference,str) and re.fullmatch(r"(?:SO|SA)[0-9]{1,12}",reference) is not None and (scope==ALL_APPROVED or scope==reference)

def scope_check(data,scope):
    if not valid_scope(scope) or any(not scope_allows(scope,e["snapshot"]["order"]["reference"]) for e in data["entries"].values()):
        raise ValueError("Approved release contains orders outside the configured scope.")

def access_expiry(snapshot,days):
    if type(days) is not int or days not in ACCESS_DAYS:
        raise ValueError("Select an online availability of 1, 7 or 30 days.")
    return c.stamp(c.parse_stamp(snapshot["released_utc"])+timedelta(days=days))

EMAIL=re.compile(r"\b[^\s@]+@[^\s@]+\.[A-Za-z]{2,}\b")
PHONE=re.compile(r"(?<![A-Za-z0-9])(?:\+\d|\(?0\d)[\d ()-]{6,23}\d(?!\d)")

def phone_review_needed(snapshot):
    """Advisory only: a reviewed site telephone may be necessary for delivery."""
    addr=snapshot["order"].get("delivery_address") or ""
    return any(sum(ch.isdigit() for ch in m.group())>=8 for m in PHONE.finditer(addr))

def ensure_address_review(snapshot):
    addr=snapshot["order"].get("delivery_address") or ""
    # Phone-like text is allowed after the operator reviews the exact address.
    # Email remains blocked; this is not a comprehensive contact-data detector.
    if EMAIL.search(addr):
        raise ValueError("Remove email details from the customer-facing delivery address and re-approve locally.")

def validate(data,revision,now):
    if type(revision) is not int or not 1<=revision<=999999999:
        raise ValueError("Invalid pilot generation.")
    c.keys(data,"schema mode generated_utc entries access_until")
    if type(data["access_until"]) is not dict:
        raise ValueError("Invalid online expiration fields.")
    b._validate({k:v for k,v in data.items() if k!="access_until"},"approved",now)
    if set(data["access_until"])!=set(data["entries"]):
        raise ValueError("Online expiration does not match entries.")
    for slot,entry in data["entries"].items():
        if data["access_until"][slot] not in tuple(access_expiry(entry["snapshot"],days) for days in ACCESS_DAYS):
            raise ValueError("Invalid online availability.")
        ensure_address_review(entry["snapshot"])
        if entry["snapshot"]["order"]["project"].startswith("DEMO — "):
            raise ValueError("DEMO records cannot be published as approved CRM data.")
    return data

def empty(now):
    return dict(b.empty("approved",now),access_until={})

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
        if body["schema"] not in (SCHEMA,LEGACY_SCHEMA) or type(body["revision"]) is not int or body["revision"]!=revision:
            raise ValueError("Approved asset generation mismatch.")
        data=body["bundle"]
        if body["schema"]==LEGACY_SCHEMA:
            b._validate(data,"approved",now)
            # Old publications keep their original 24-hour expiration.
            data=dict(data,access_until={slot:e["snapshot"]["expires_utc"] for slot,e in data["entries"].items()})
        return validate(data,revision,now)
    except Exception as exc:
        raise ValueError("Approved encrypted pilot data is invalid or unavailable.") from None

def update(data,slot,entry,now,days=1):
    entries=data["entries"]
    access=data["access_until"]
    old=entries.get(slot)
    if entry is not None:
        ensure_address_review(entry["snapshot"])
        if old is not None and old["binding"]!=entry["binding"]:
            raise ValueError("Order/customer binding changed; remove the previous online release first.")
        if old is not None and old["revision"]>entry["revision"]:
            raise ValueError("Newer approved online revision already exists.")
    if entry is not None:
        if c.parse_stamp(entry["snapshot"]["expires_utc"])<=now:
            raise ValueError("Local snapshot expired; review and approve again.")
        expiry=access_expiry(entry["snapshot"],days)
    for s in list(entries):
        if c.parse_stamp(access[s])<=now:
            entries.pop(s)
            access.pop(s)
    if entry is None:
        entries.pop(slot,None)
        access.pop(slot,None)
    else:
        entries[slot]=entry
        access[slot]=expiry
    data["generated_utc"]=c.stamp(now)
    return data

def lookup(raw,key,revision,token,now=None):
    digest=c.token_hash(token)
    if digest is None:return None
    now=now or c.now_utc()
    data=decode(raw,key,revision,now)
    for slot,entry in data["entries"].items():
        if entry["token_hash"]==digest:
            s=entry["snapshot"]
            if not c.parse_stamp(s["released_utc"])<=now<c.parse_stamp(data["access_until"][slot]):return None
            result=dict(s["order"])
            result.setdefault("delivery_address",None)
            result.setdefault("post_code",None)
            result.update(updates=s["updates"],events=[],generated_utc=s["released_utc"],expires_utc=data["access_until"][slot],stale=now>=c.parse_stamp(s["expires_utc"]))
            return result
    return None
