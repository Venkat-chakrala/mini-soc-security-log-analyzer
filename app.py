import io
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from detector import analyze_logs, normalize_logs, make_demo_logs

st.set_page_config(
    page_title="Mini SOC | Security Log Analyzer",
    page_icon="🛡️",
    layout="wide",
)

# Lightweight styling for a clean SOC-style interface.
st.markdown("""
<style>
    .block-container {padding-top: 1.6rem; padding-bottom: 2rem;}
    div[data-testid="stMetric"] {
        background: rgba(128,128,128,0.08);
        border: 1px solid rgba(128,128,128,0.18);
        padding: 14px 16px;
        border-radius: 12px;
    }
    .small-note {font-size: 0.88rem; opacity: 0.8;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Mini SOC — Security Log Analyzer")
st.caption("A beginner-friendly security operations dashboard for analyzing authentication logs.")

with st.sidebar:
    st.header("Analysis settings")
    threshold = st.slider("Failed attempts threshold", 2, 20, 5)
    window_minutes = st.slider("Detection time window (minutes)", 1, 60, 10)
    st.divider()
    st.markdown("**Data source**")
    source = st.radio("Choose log data", ["Built-in demo data", "Upload CSV"], index=0)
    uploaded_file = None
    if source == "Upload CSV":
        uploaded_file = st.file_uploader("Upload authentication logs", type=["csv"])
    st.divider()
    st.markdown(
        "<div class='small-note'>Demo project only. It analyzes supplied log records; "
        "it does not monitor devices or block network traffic.</div>",
        unsafe_allow_html=True,
    )

if source == "Built-in demo data":
    raw_df = make_demo_logs()
    st.info("Showing synthetic demonstration data. The IP addresses are reserved documentation examples, not real attackers.")
elif uploaded_file is not None:
    try:
        raw_df = pd.read_csv(uploaded_file)
    except Exception as exc:
        st.error(f"Could not read the CSV file: {exc}")
        st.stop()
else:
    st.warning("Upload a CSV file to begin, or select Built-in demo data.")
    st.markdown("""
    **Required columns**
    - `timestamp` — date/time, preferably ISO format (example: `2026-12-08 10:15:00`)
    - `ip_address` — source IP address
    - `username` — account name
    - `status` — `success` or `failed`
    """)
    st.stop()

try:
    logs = normalize_logs(raw_df)
except ValueError as exc:
    st.error(str(exc))
    st.stop()

if logs.empty:
    st.warning("No valid log records were found.")
    st.stop()

alerts, enriched = analyze_logs(
    logs,
    threshold=threshold,
    window_minutes=window_minutes,
)

total_events = len(enriched)
failed_count = int((enriched["status"] == "failed").sum())
success_count = int((enriched["status"] == "success").sum())
unique_ips = enriched["ip_address"].nunique()
alert_count = len(alerts)

st.subheader("Security overview")
m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total events", f"{total_events:,}")
m2.metric("Failed logins", f"{failed_count:,}")
m3.metric("Successful logins", f"{success_count:,}")
m4.metric("Unique IPs", f"{unique_ips:,}")
m5.metric("Potential threats", f"{alert_count:,}", delta="Review alerts" if alert_count else "No threshold exceeded")

if alert_count:
    st.error(f"⚠️ {alert_count} potential brute-force pattern(s) detected. Review the alert table below.")
else:
    st.success("No IP address exceeded the configured failed-attempt threshold in the selected time window.")

left, right = st.columns(2)
with left:
    st.markdown("#### Login outcomes")
    outcome_counts = enriched["status"].value_counts().rename_axis("status").reset_index(name="count")
    fig = px.pie(outcome_counts, names="status", values="count", hole=0.58,
                 color="status", color_discrete_map={"success": "#16a34a", "failed": "#dc2626"})
    fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), legend_title_text="")
    st.plotly_chart(fig, use_container_width=True)

with right:
    st.markdown("#### Events over time")
    timeline = enriched.set_index("timestamp").resample("5min").size().reset_index(name="events")
    fig = px.line(timeline, x="timestamp", y="events", markers=True,
                  labels={"timestamp": "Time", "events": "Events"})
    fig.update_layout(margin=dict(t=10, b=10, l=10, r=10))
    st.plotly_chart(fig, use_container_width=True)

st.markdown("#### Potential brute-force alerts")
if alerts.empty:
    st.write("No alerts to display for the current threshold and time window.")
else:
    display_alerts = alerts.copy()
    display_alerts["first_seen"] = display_alerts["first_seen"].dt.strftime("%Y-%m-%d %H:%M:%S")
    display_alerts["last_seen"] = display_alerts["last_seen"].dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(display_alerts, use_container_width=True, hide_index=True)
    st.download_button(
        "⬇️ Download alerts as CSV",
        data=alerts.to_csv(index=False).encode("utf-8"),
        file_name="mini_soc_alerts.csv",
        mime="text/csv",
    )

st.markdown("#### Top source IP addresses")
top_ips = (
    enriched.groupby("ip_address")
    .agg(total_events=("status", "size"), failed_attempts=("status", lambda x: int((x == "failed").sum())))
    .reset_index()
    .sort_values(["failed_attempts", "total_events"], ascending=False)
    .head(10)
)
fig = px.bar(top_ips, x="ip_address", y="failed_attempts", hover_data=["total_events"],
             labels={"ip_address": "Source IP", "failed_attempts": "Failed attempts"})
fig.update_layout(margin=dict(t=10, b=10, l=10, r=10))
st.plotly_chart(fig, use_container_width=True)

with st.expander("View normalized log records"):
    st.dataframe(enriched.sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)
    st.download_button(
        "⬇️ Download normalized logs",
        data=enriched.to_csv(index=False).encode("utf-8"),
        file_name="normalized_security_logs.csv",
        mime="text/csv",
    )

with st.expander("Detection logic and limitations"):
    st.markdown("""
    **Rule:** For each source IP address, the analyzer sorts failed login events by time and checks
    whether at least the configured number of failures occur within the configured rolling time window.
    If the rule is met, it creates a potential brute-force alert.

    **Important limitations**
    - This is a rule-based educational prototype, not a production SIEM/SOC platform.
    - It analyzes only the records supplied by the user; it does not collect live system logs.
    - Repeated failures can also be caused by a legitimate user mistyping a password.
    - IP addresses can be shared, proxied, or spoofed in some environments; an alert is a lead for investigation,
      not proof of an attack.
    """)

st.caption("Mini SOC Security Log Analyzer • Built with Python, Pandas, Plotly and Streamlit")
