"""Standard customer journey inferred ONLY from the last approved current stage.
Previous steps are not reported as completed without recorded evidence.
No dates, percentages or unresolved history are fabricated.
"""
import html
STEPS=(
    ("received","Order received"),
    ("review","Awaiting approval / Technical review"),
    ("scheduled","Scheduled for production"),
    ("production","In production"),
    ("ppc","PPC / finishing"),
    ("dispatch","Packing / dispatch"),
    ("transit","In transit"),
    ("delivered","Delivered"),
)
STAGE_STEP={
    "Order Received":"received", "Order being processed":"received",
    "Technical Review":"review", "Awaiting Approval":"review",
    "Scheduled for Production":"scheduled",
    "In Production":"production", "Assembly":"production", "Quality Control":"production",
    "In PPC":"ppc", "Packing & Preparation":"dispatch",
    "Ready for Dispatch":"dispatch", "Partially Dispatched":"dispatch",
    "In Transit":"transit", "Partially Delivered":"transit", "Delivered":"delivered",
}
EXCEPTIONS=("On Hold","Cancelled")

def states(stage):
    index=next((i for i,(key,_) in enumerate(STEPS) if key==STAGE_STEP.get(stage)),None)
    return [{"label":label,"state":"unconfirmed" if index is None else
             "current" if i==index else "earlier" if i<index else "upcoming",
             "detail":stage if i==index else None} for i,(_,label) in enumerate(STEPS)]

def render(st,stage):
    st.subheader("Status timeline")
    if stage in EXCEPTIONS:
        st.warning(f"Current status: {stage}. No workflow completion is inferred.")
    elif stage is None:
        st.caption("Current stage not confirmed.")
    rows=[]
    for step in states(stage):
        status=step["state"]
        current=status=="current"
        accent="#287cc1" if current else "#7a8796"
        text=html.escape(step["label"])
        detail=(html.escape(str(step["detail"]))+" · Current approved stage") if current else {
            "earlier":"Earlier workflow step",
            "upcoming":"Upcoming",
            "unconfirmed":"Not confirmed",
        }[status]
        aria=' aria-current="step"' if current else ""
        rows.append(f'<li{aria} style="position:relative;list-style:none;padding:0 0 17px 26px;'
                    'border-left:2px solid rgba(125,145,164,.35);margin:0">'
                    f'<span aria-hidden="true" style="position:absolute;left:-9px;top:3px;'
                    f'width:16px;height:16px;border:2px solid {accent};border-radius:50%;'
                    f'background:{"#287cc1" if current else "transparent"}"></span>'
                    f'<div style="font-size:1rem;font-weight:{700 if current else 500};'
                    f'{"color:#287cc1;" if current else "opacity:.82;"}">{text}</div>'
                    f'<div style="font-size:.77rem;opacity:.72">{detail}</div></li>')
    st.markdown('<ol style="margin:8px 0 0 12px;padding:0">'+"".join(rows)+"</ol>",unsafe_allow_html=True)
    st.caption("Standard workflow. Only the current approved stage is confirmed; earlier steps are not independently marked complete.")
