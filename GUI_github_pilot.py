"""Aluclad Portal v0.9 — approved GitHub pilot, never connects to SQL."""
import html
import streamlit as st
import portal_online_bundle as bundle
import portal_github_approved_transport as transport
import portal_approved_bundle as approved
import portal_local_contract as c
from portal_data import format_utc
from portal_status_timeline import render as render_timeline

st.set_page_config(page_title="Aluclad | Order Status Tracker",page_icon="📦",layout="centered")

def esc(v):return html.escape(str(v),quote=True)
def header():
    st.markdown("""
<div style="background:#142747;color:white;padding:25px 24px;border-radius:12px;margin-bottom:16px">
<div style="font-size:23px;font-weight:650">aluclad<span style="font-weight:400;color:#d4dde6">systems</span></div>
<div style="font-size:28px;font-weight:650;margin-top:12px;line-height:1.2">Order Status Tracker</div>
<div style="font-size:14px;color:#c6d4e5;margin-top:7px">Customer Portal</div></div>
""",unsafe_allow_html=True)

def value(label,text):
    st.caption(label)
    st.markdown(f'<div style="font-size:1.35rem;line-height:1.4;overflow-wrap:anywhere;white-space:pre-wrap">{esc(text)}</div>',unsafe_allow_html=True)

def show(order):
    st.subheader(order["project"])
    if order.get("stale"):
        st.warning("These are the last approved order details. They have not been updated in the last 24 hours.")
    st.caption("Order reference");st.text(order["reference"])
    if order.get("package"):st.caption("Package");st.text(order["package"])
    if order.get("delivery_address") or order.get("post_code"):
        st.subheader("Delivery details")
        if order.get("delivery_address"):st.caption("Delivery address");st.text(order["delivery_address"])
        if order.get("post_code"):st.caption("Post code");st.text(order["post_code"])
    a,b=st.columns(2)
    with a:value("Current stage",order["stage"] or "Not confirmed")
    with b:value("Estimated delivery",order["estimated_delivery"] or "TBC")
    st.subheader("Order progress")
    for col,(label,k) in zip(st.columns(3),(("Production","production"),("PPC","ppc"),("Dispatch","dispatch"))):
        with col:
            with st.container(border=True):
                st.caption(label)
                v=order[k]
                st.metric(label,"N/A" if v is None else f"{v:g}%",label_visibility="collapsed")
                if v is not None:st.progress(float(v)/100)
    render_timeline(st,order["stage"])
    st.subheader("Latest customer updates")
    for u in order["updates"]:
        st.markdown('<div style="background:#f4f6f9;color:#20374f;border:1px solid #dce3ed;border-radius:8px;padding:15px;margin-bottom:10px">'
                    f'<div style="white-space:pre-wrap;overflow-wrap:anywhere">{esc(u["message"])}</div>'
                    f'<div style="font-size:12px;color:#526274;margin-top:10px">{esc(format_utc(u["approved_utc"]))}</div></div>',
                    unsafe_allow_html=True)
    st.caption("Last approved update: "+format_utc(order["generated_utc"]))
    st.divider()
    st.caption("Order information is provided for tracking purposes and may be subject to approved operational updates.")

@st.cache_data(ttl=45,show_spinner=False,max_entries=1)
def fetch_encrypted(repo, _read_token):
    return transport.GitHub(repo, _read_token).get_current()

header()
try:
    repo=st.secrets["PORTAL_GITHUB_REPO"]
    read_token=st.secrets["PORTAL_GITHUB_READ_TOKEN"]
    key=st.secrets["PORTAL_BUNDLE_KEY"]
    if st.secrets.get("PORTAL_BUNDLE_MODE")!="approved":raise ValueError()
    scope=st.secrets["PORTAL_PILOT_SO"]
    if not approved.valid_scope(scope):raise ValueError()
    transport.validate_repo(repo)
    bundle._key(key)
    mode="approved"
except Exception:
    st.error("Portal configuration is not available.")
    st.stop()
st.info("CONTROLLED PILOT · Approved order updates only.")
st.caption("Enter the private tracking code supplied by Aluclad. Approved updates refresh within approximately 45–90 seconds.")
with st.form("tracking"):
    input_code=st.text_input("Tracking code",type="password",key="pilot_code_input")
    opened=st.form_submit_button("View order")
if opened:st.session_state["online_code"]=input_code.strip()
def clear_order():
    st.session_state.pop("online_code",None)
    st.session_state["pilot_code_input"]=""
st.button("Clear order",on_click=clear_order)
token=st.session_state.get("online_code","")
def panel():
    if not token:return
    if c.token_hash(token) is None:
        st.warning("No current order is available for this tracking code.");return
    try:
        # Only ciphertext is cached. No code, decrypted order or key is cached globally.
        revision,raw=fetch_encrypted(repo,read_token)
        data=approved.decode(raw,key,revision,c.now_utc())
        approved.scope_check(data,scope)
        order=approved.lookup(raw,key,revision,token)
        if order and not approved.scope_allows(scope,order["reference"]):raise ValueError("Unexpected approved order")
    except Exception:
        st.warning("Order information is temporarily unavailable.");return
    if not order:
        st.warning("No current order is available for this tracking code.");return
    show(order)
fragment=getattr(st,"fragment",None)
if callable(fragment):
    fragment(run_every="45s")(panel)()
else:
    if st.button("Refresh order"):
        fetch_encrypted.clear()
    panel()
