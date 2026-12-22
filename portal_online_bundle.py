"""Encrypted, bounded portal snapshots shared through an existing file host.
No network write, no credentials or real order data in source. Fernet key is
configured by the operator; tracking codes are independent of this key.
"""
import base64
import hashlib
import json
import os
import re
import threading
import tempfile
from pathlib import Path
from datetime import timedelta
try:
    from . import portal_local_contract as c
except ImportError:
    import portal_local_contract as c
from cryptography.fernet import Fernet, InvalidToken

SCHEMA="aluclad.online-bundle.v1"
MAX_BYTES=16_000_000
MAX_ENTRIES=100
MODES=("demo","approved")
WRITE_LOCK=threading.Lock() # one publisher process/machine, no distributed lock
HEX=re.compile(r"[0-9a-f]{64}")

def _key(key):
    if not isinstance(key,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}=",key):
        raise ValueError("Invalid bundle encryption key.")
    try:
        if len(base64.urlsafe_b64decode(key))!=32:raise ValueError()
        return Fernet(key.encode("ascii"))
    except (ValueError,TypeError):
        raise ValueError("Invalid bundle encryption key.") from None

def _bytes(obj):
    return json.dumps(obj,ensure_ascii=False,allow_nan=False,separators=(",",":")).encode("utf-8")

def _validate(bundle,mode,now):
    c.keys(bundle,"schema mode generated_utc entries")
    if mode not in MODES or bundle["schema"]!=SCHEMA or bundle["mode"]!=mode:
        raise ValueError("Unexpected bundle mode or schema.")
    generated=c.parse_stamp(bundle["generated_utc"])
    if generated>now+timedelta(seconds=30):
        raise ValueError("Future bundle timestamp.")
    entries=bundle["entries"]
    if type(entries) is not dict or len(entries)>MAX_ENTRIES:
        raise ValueError("Invalid bundle size.")
    seen=set()
    for slot,e in entries.items():
        if not HEX.fullmatch(slot):raise ValueError("Invalid slot.")
        c.keys(e,"binding token_hash revision snapshot")
        for field in ("binding","token_hash"):
            if not isinstance(e[field],str) or not HEX.fullmatch(e[field]):raise ValueError("Invalid entry identity.")
        if e["token_hash"] in seen:raise ValueError("Duplicate tracking code.")
        seen.add(e["token_hash"])
        if type(e["revision"]) is not int or e["revision"]<1:raise ValueError("Invalid revision.")
        s=c.validate(_bytes(e["snapshot"]))
        if c.parse_stamp(s["released_utc"])>generated:
            raise ValueError("Invalid release time.")
        if mode=="demo" and not s["order"]["project"].startswith("DEMO — "):
            raise ValueError("Demo bundle refuses non-demo labels.")
    return bundle

def empty(mode,now):
    return {"schema":SCHEMA,"mode":mode,"generated_utc":c.stamp(now),"entries":{}}

def decrypt(blob,key,mode,now=None):
    now=now or c.now_utc()
    if type(blob) is not bytes or not 1<=len(blob)<=MAX_BYTES:
        raise ValueError("Invalid encrypted bundle size.")
    try:
        plain=_key(key).decrypt(blob)
        bundle=json.loads(plain.decode("utf-8"),object_pairs_hook=c.strict_object)
    except (InvalidToken,UnicodeError,ValueError,TypeError,RecursionError):
        raise ValueError("Encrypted portal file is unavailable or invalid.") from None
    return _validate(bundle,mode,now)

def encrypt(bundle,key,mode,now=None):
    now=now or c.now_utc()
    blob=_key(key).encrypt(_bytes(_validate(bundle,mode,now)))
    if len(blob)>MAX_BYTES:raise ValueError("Encrypted bundle too large.")
    return blob

def lookup(blob,key,mode,token,now=None):
    """No ID lookup, listing, plaintext client cache, or fallback."""
    now=now or c.now_utc()
    token_digest=c.token_hash(token)
    if token_digest is None:return None
    bundle=decrypt(blob,key,mode,now)
    for e in bundle["entries"].values():
        if e["token_hash"]==token_digest:
            x=e["snapshot"]
            if not c.parse_stamp(x["released_utc"])<=now<c.parse_stamp(x["expires_utc"]):return None
            result=dict(x["order"])
            result.setdefault("delivery_address",None)
            result.setdefault("post_code",None)
            result.update(updates=x["updates"],events=[],generated_utc=x["released_utc"],expires_utc=x["expires_utc"])
            return result
    return None

def read_file(path,key,mode,now):
    p=Path(path)
    if not p.exists():return empty(mode,now)
    with p.open("rb") as f:raw=f.read(MAX_BYTES+1)
    return decrypt(raw,key,mode,now)

def _write(path,blob):
    """Only ciphertext reaches the destination or temp file."""
    p=Path(path)
    if not p.is_absolute() or p.suffix.lower()!=".enc" or not p.parent.is_dir():
        raise ValueError("Select an existing folder and an absolute .enc file path.")
    temp=None
    try:
        with tempfile.NamedTemporaryFile(dir=p.parent,prefix=".aluclad-",suffix=".tmp",delete=False) as f:
            temp=Path(f.name)
            f.write(blob);f.flush();os.fsync(f.fileno())
        os.replace(temp,p)
    finally:
        if temp is not None and temp.exists():temp.unlink()

def update_file(path,key,mode,slot,entry=None,now=None):
    """Replace/remove only one explicitly chosen slot; retain other unexpired entries."""
    now=now or c.now_utc()
    if not isinstance(slot,str) or not HEX.fullmatch(slot):raise ValueError("Invalid slot.")
    with WRITE_LOCK:
        bundle=read_file(path,key,mode,now)
        entries=bundle["entries"]
        old=entries.get(slot)
        if entry is not None:
            if old and old["binding"]!=entry["binding"]:
                raise ValueError("Previous customer identity changed. Remove old online entry first.")
            if old and old["revision"]>entry["revision"]:
                raise ValueError("Newer online revision exists.")
        for k in list(entries):
            if c.parse_stamp(entries[k]["snapshot"]["expires_utc"])<=now:entries.pop(k)
        if entry is None:entries.pop(slot,None)
        else:
            if c.parse_stamp(entry["snapshot"]["expires_utc"])<=now:
                raise ValueError("Approved local release expired.")
            entries[slot]=entry
        bundle["generated_utc"]=c.stamp(now)
        blob=encrypt(bundle,key,mode,now)
        _write(path,blob)
    return len(entries)
