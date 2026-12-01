"""
Streamlit Dashboard for Auto Alert Triage System.
Run: streamlit run dashboards/streamlit_dashboard.py
"""

import os
import sys
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from triage.ingestion import ingest_alert
from models.predictor import predict_proba

st.set_page_config(
    page_title="Auto Alert Triage System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Global CSS ──────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* Hide Streamlit default header chrome */
#MainMenu, footer, header { visibility: hidden; }

/* Metric card overrides */
[data-testid="metric-container"] {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 16px 20px;
}
[data-testid="metric-container"] label {
    color: #94a3b8 !important;
    font-size: 0.75rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em;
    text-transform: uppercase;
}
[data-testid="metric-container"] [data-testid="metric-value"] {
    font-size: 2rem !important;
    font-weight: 700 !important;
    color: #f1f5f9 !important;
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
    background: #0f172a;
    border-right: 1px solid #1e293b;
}
section[data-testid="stSidebar"] .block-container { padding-top: 1rem; }

/* Priority badge pill */
.badge-p1 { background:#ef4444; color:#fff; border-radius:6px; padding:2px 10px; font-weight:700; font-size:0.8rem; }
.badge-p2 { background:#f97316; color:#fff; border-radius:6px; padding:2px 10px; font-weight:700; font-size:0.8rem; }
.badge-p3 { background:#eab308; color:#0f172a; border-radius:6px; padding:2px 10px; font-weight:700; font-size:0.8rem; }
.badge-p4 { background:#22c55e; color:#0f172a; border-radius:6px; padding:2px 10px; font-weight:700; font-size:0.8rem; }

/* Section divider */
hr { border-color: #1e293b !important; }

/* Expander header */
details summary { font-weight: 600; }
</style>
""", unsafe_allow_html=True)

# ── Plotly theme defaults ───────────────────────────────────────────────────
PLOTLY_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font_color="#94a3b8",
    font_size=12,
    margin=dict(l=10, r=10, t=40, b=10),
    colorway=["#ef4444", "#f97316", "#eab308", "#22c55e", "#3b82f6", "#a855f7"],
)
PRIORITY_COLORS = {"P1": "#ef4444", "P2": "#f97316", "P3": "#eab308", "P4": "#22c55e"}
RISK_COLORS = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#22c55e"}

# ── Data loader ─────────────────────────────────────────────────────────────
@st.cache_data(show_spinner=False)
def load_demo_alerts(n: int = 300) -> pd.DataFrame:
    data_path = os.path.join(ROOT, "data", "raw_alerts.csv")
    if not os.path.exists(data_path):
        return pd.DataFrame()
    df_raw = pd.read_csv(data_path).head(n)
    rows = []
    for _, row in df_raw.iterrows():
        raw = row.to_dict()
        prob = predict_proba(raw)
        triaged = ingest_alert(raw, ml_probability=prob)
        triaged["ml_probability"] = round(prob, 4)
        rows.append(triaged)
    return pd.DataFrame(rows)

# ── Sidebar ─────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">
      <span style="font-size:1.6rem;">🛡️</span>
      <div>
        <div style="font-size:0.65rem;color:#ef4444;font-weight:700;letter-spacing:.12em;text-transform:uppercase;">SOC Platform</div>
        <div style="font-size:1.1rem;font-weight:800;color:#f1f5f9;line-height:1.1;">Alert Triage</div>
      </div>
    </div>
    """, unsafe_allow_html=True)
    st.markdown("<hr style='margin:12px 0'>", unsafe_allow_html=True)

    page = st.radio(
        "Navigate",
        ["📊  Overview", "🚨  Alert Queue", "🔍  Submit Alert", "🌍  Threat Map", "💡  Recommendations"],
        label_visibility="collapsed",
    )
    st.markdown("<hr style='margin:12px 0'>", unsafe_allow_html=True)
    st.caption("Auto Alert Triage System v1.0")

page_key = page.split("  ")[1].strip()

# ── Load data ────────────────────────────────────────────────────────────────
with st.spinner("Loading triage engine…"):
    df = load_demo_alerts(300)

if df.empty:
    st.error("Dataset not found. Run `python data/generate_dataset.py` then `python models/train_model.py`.")
    st.stop()

# ══════════════════════════════════════════════════════════════════════════════
# PAGE: OVERVIEW
# ══════════════════════════════════════════════════════════════════════════════
if page_key == "Overview":
    st.markdown("## 📊 SOC Alert Overview")
    st.caption("Real-time triage metrics across all ingested alerts")

    p1 = int((df["priority"] == "P1").sum())
    p2 = int((df["priority"] == "P2").sum())
    p_fp = int((df.get("outcome", pd.Series()) == "False Positive").sum()) if "outcome" in df.columns else 0
    avg_score = df["risk_score"].mean()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Alerts", f"{len(df):,}")
    c2.metric("🔴 P1 — Critical", f"{p1:,}", delta=None)
    c3.metric("🟠 P2 — High", f"{p2:,}", delta=None)
    c4.metric("Avg Risk Score", f"{avg_score:.1f} / 100")

    st.markdown("<hr>", unsafe_allow_html=True)

    col1, col2 = st.columns(2)

    with col1:
        priority_counts = df["priority"].value_counts().reset_index()
        priority_counts.columns = ["Priority", "Count"]
        fig = go.Figure(go.Pie(
            labels=priority_counts["Priority"],
            values=priority_counts["Count"],
            marker_colors=[PRIORITY_COLORS.get(p, "#666") for p in priority_counts["Priority"]],
            hole=0.45,
            textinfo="label+percent",
            textfont_size=13,
        ))
        fig.update_layout(title="Alert Priority Distribution", **PLOTLY_LAYOUT)
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        risk_order = ["Critical", "High", "Medium", "Low"]
        risk_counts = df["risk_level"].value_counts().reindex(risk_order, fill_value=0).reset_index()
        risk_counts.columns = ["Risk Level", "Count"]
        fig2 = go.Figure(go.Bar(
            x=risk_counts["Risk Level"],
            y=risk_counts["Count"],
            marker_color=[RISK_COLORS[r] for r in risk_counts["Risk Level"]],
            text=risk_counts["Count"],
            textposition="outside",
        ))
        fig2.update_layout(title="Risk Level Distribution", xaxis_showgrid=False, **PLOTLY_LAYOUT)
        st.plotly_chart(fig2, use_container_width=True)

    st.subheader("Top Alert Types")
    type_counts = df["alert_type"].value_counts().head(12).reset_index()
    type_counts.columns = ["Alert Type", "Count"]
    fig3 = go.Figure(go.Bar(
        y=type_counts["Alert Type"],
        x=type_counts["Count"],
        orientation="h",
        marker_color="#ef4444",
        marker_opacity=0.85,
        text=type_counts["Count"],
        textposition="outside",
    ))
    fig3.update_layout(
        title="Top 12 Alert Types by Volume",
        yaxis=dict(autorange="reversed"),
        xaxis_showgrid=False,
        height=380,
        **PLOTLY_LAYOUT,
    )
    st.plotly_chart(fig3, use_container_width=True)

    # Risk score timeline
    if "timestamp" in df.columns:
        try:
            df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
            df_time = df.dropna(subset=["ts"]).sort_values("ts")
            df_time["hour"] = df_time["ts"].dt.floor("h")
            hourly = df_time.groupby("hour")["risk_score"].mean().reset_index()
            fig4 = go.Figure(go.Scatter(
                x=hourly["hour"], y=hourly["risk_score"],
                mode="lines", fill="tozeroy",
                line=dict(color="#ef4444", width=2),
                fillcolor="rgba(239,68,68,0.15)",
            ))
            fig4.update_layout(title="Avg Risk Score Over Time", yaxis_range=[0, 100], **PLOTLY_LAYOUT)
            st.plotly_chart(fig4, use_container_width=True)
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: ALERT QUEUE
# ══════════════════════════════════════════════════════════════════════════════
elif page_key == "Alert Queue":
    st.markdown("## 🚨 Alert Queue")
    st.caption("Prioritized list of all triaged alerts — highest risk first")

    fc1, fc2 = st.columns([2, 1])
    with fc1:
        p_filter = st.multiselect("Priority", ["P1", "P2", "P3", "P4"], default=["P1", "P2"])
    with fc2:
        min_score = st.slider("Min Risk Score", 0, 100, 0)

    filtered = df.copy()
    if p_filter:
        filtered = filtered[filtered["priority"].isin(p_filter)]
    filtered = filtered[filtered["risk_score"] >= min_score]
    filtered = filtered.sort_values("risk_score", ascending=False)

    # Map priority to labelled icon — no pandas Styler (avoids pyarrow crash)
    PRIORITY_ICONS = {"P1": "🔴 P1", "P2": "🟠 P2", "P3": "🟡 P3", "P4": "🟢 P4"}
    RISK_ICONS = {"Critical": "🔴 Critical", "High": "🟠 High", "Medium": "🟡 Medium", "Low": "🟢 Low"}

    display_cols = ["alert_id", "alert_type", "severity", "source_ip", "risk_score", "risk_level", "priority", "mitre_technique"]
    available_cols = [c for c in display_cols if c in filtered.columns]
    disp = filtered[available_cols].copy()
    if "priority" in disp.columns:
        disp["priority"] = disp["priority"].map(PRIORITY_ICONS)
    if "risk_level" in disp.columns:
        disp["risk_level"] = disp["risk_level"].map(RISK_ICONS)

    st.markdown(f"**{len(disp):,} alerts** matching filters")

    # st.dataframe uses pyarrow in Streamlit 1.35 — render as HTML instead
    html = disp.to_html(index=False, escape=True, border=0)
    st.markdown(f"""
<style>
.alert-tbl {{ width:100%; border-collapse:collapse; font-size:0.82rem; }}
.alert-tbl th {{
    background:#1e293b; color:#94a3b8; text-align:left;
    padding:8px 12px; border-bottom:1px solid #334155;
    font-size:0.7rem; letter-spacing:.08em; text-transform:uppercase; white-space:nowrap;
}}
.alert-tbl td {{
    padding:7px 12px; border-bottom:1px solid #1e293b;
    color:#e2e8f0; white-space:nowrap;
}}
.alert-tbl tr:hover td {{ background:#1e293b55; }}
</style>
<div style="overflow:auto; max-height:460px; border:1px solid #334155; border-radius:8px;">
{html.replace('<table', '<table class="alert-tbl"')}
</div>
""", unsafe_allow_html=True)

    st.download_button(
        "⬇️ Export Alerts CSV",
        data=filtered[available_cols].to_csv(index=False),
        file_name="triaged_alerts.csv",
        mime="text/csv",
    )


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: SUBMIT ALERT
# ══════════════════════════════════════════════════════════════════════════════
elif page_key == "Submit Alert":
    st.markdown("## 🔍 Submit New Alert")
    st.caption("Run a single alert through the full triage pipeline in real time")

    with st.form("alert_form"):
        c1, c2 = st.columns(2)
        source_ip = c1.text_input("Source IP", value="45.23.12.44")
        dest_ip = c2.text_input("Destination IP", value="192.168.1.100")
        protocol = c1.selectbox("Protocol", ["TCP", "UDP", "HTTP", "HTTPS", "DNS", "SMB", "ICMP"])
        port = c2.number_input("Destination Port", min_value=1, max_value=65535, value=445)
        severity = c1.selectbox("Severity", ["Low", "Medium", "High", "Critical"], index=2)
        alert_type = c2.selectbox(
            "Alert Type",
            ["Brute Force", "Port Scan", "SQL Injection", "Malware Download",
             "Ransomware Activity", "Phishing Email", "C2 Communication",
             "Data Exfiltration", "Lateral Movement", "Failed Login", "Anomalous Traffic"],
        )
        c3, c4 = st.columns(2)
        freq = c3.slider("Alert Frequency (last hour)", 1, 50, 10)
        rep = c4.slider("Source Reputation Score", 0.0, 1.0, 0.75, step=0.05)
        submitted = st.form_submit_button("🚀 Run Triage Pipeline", use_container_width=True)

    if submitted:
        raw = {
            "source_ip": source_ip, "destination_ip": dest_ip,
            "protocol": protocol, "port": int(port),
            "severity": severity, "alert_type": alert_type,
            "alert_frequency": int(freq), "source_reputation": float(rep),
        }
        with st.spinner("Normalizing → Enriching → Scoring → Prioritizing…"):
            ml_prob = predict_proba(raw)
            result = ingest_alert(raw, ml_probability=ml_prob)

        risk = result.get("risk_score", 0)
        priority = result.get("priority", "P4")
        risk_level = result.get("risk_level", "Low")

        # Result banner
        banner_colors = {"P1": "#ef4444", "P2": "#f97316", "P3": "#eab308", "P4": "#22c55e"}
        banner_text = {"P1": "CRITICAL THREAT", "P2": "HIGH PRIORITY", "P3": "MEDIUM PRIORITY", "P4": "LOW PRIORITY"}
        bc = banner_colors.get(priority, "#666")
        bt = banner_text.get(priority, priority)
        st.markdown(f"""
        <div style="background:{bc}22;border:1px solid {bc};border-radius:10px;padding:16px 20px;margin:12px 0;">
          <div style="color:{bc};font-weight:800;font-size:1.1rem;letter-spacing:.05em;">
            {priority} — {bt}
          </div>
          <div style="color:#f1f5f9;font-size:1.8rem;font-weight:700;margin-top:4px;">
            Risk Score: {risk:.1f} / 100 &nbsp;·&nbsp; {risk_level}
          </div>
        </div>
        """, unsafe_allow_html=True)

        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("**Pipeline Scores**")
            st.json({
                "risk_score": result.get("risk_score"),
                "risk_level": result.get("risk_level"),
                "priority": result.get("priority"),
                "ml_probability": round(ml_prob, 4),
                "threat_intel_score": result.get("threat_intel_score"),
            })
        with col2:
            st.markdown("**🗺️ MITRE ATT&CK**")
            tech = result.get("mitre_technique", "Unknown")
            st.markdown(f"""
            <div style="background:#1e293b;border:1px solid #334155;border-radius:8px;padding:14px;">
              <span style="color:#ef4444;font-family:monospace;font-size:0.95rem;">{tech}</span>
            </div>
            """, unsafe_allow_html=True)
        with col3:
            st.markdown("**💡 Response Recommendation**")
            st.info(result.get("recommendation", "N/A"))

        # Risk score gauge
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=risk,
            title={"text": "Risk Score", "font": {"color": "#94a3b8", "size": 14}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#475569"},
                "bar": {"color": bc},
                "bgcolor": "#1e293b",
                "bordercolor": "#334155",
                "steps": [
                    {"range": [0, 30], "color": "#14532d"},
                    {"range": [30, 60], "color": "#713f12"},
                    {"range": [60, 80], "color": "#7c2d12"},
                    {"range": [80, 100], "color": "#450a0a"},
                ],
            },
            number={"font": {"color": "#f1f5f9", "size": 36}},
        ))
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=250, margin=dict(t=30, b=0, l=20, r=20))
        st.plotly_chart(fig, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: THREAT MAP
# ══════════════════════════════════════════════════════════════════════════════
elif page_key == "Threat Map":
    st.markdown("## 🌍 Threat Intelligence Overview")
    st.caption("Source IP risk analysis and attack pattern heatmap")

    col1, col2 = st.columns(2)

    with col1:
        top_ips = df.groupby("source_ip")["risk_score"].max().nlargest(15).reset_index()
        top_ips.columns = ["Source IP", "Max Risk Score"]
        fig = go.Figure(go.Bar(
            y=top_ips["Source IP"],
            x=top_ips["Max Risk Score"],
            orientation="h",
            marker=dict(
                color=top_ips["Max Risk Score"],
                colorscale=[[0, "#22c55e"], [0.5, "#f97316"], [1, "#ef4444"]],
                showscale=True,
                colorbar=dict(title="Risk", tickfont=dict(color="#94a3b8")),
            ),
            text=top_ips["Max Risk Score"].round(1),
            textposition="outside",
        ))
        fig.update_layout(
            title="Top 15 Source IPs by Max Risk Score",
            yaxis=dict(autorange="reversed"),
            xaxis_range=[0, 110],
            height=420,
            **PLOTLY_LAYOUT,
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        pivot = df.groupby(["alert_type", "severity"])["risk_score"].mean().reset_index()
        sev_order = ["Low", "Medium", "High", "Critical"]
        fig2 = px.density_heatmap(
            pivot, x="severity", y="alert_type", z="risk_score",
            category_orders={"severity": sev_order},
            color_continuous_scale=["#0f172a", "#7c2d12", "#ef4444"],
            title="Avg Risk Score: Alert Type × Severity",
        )
        fig2.update_layout(height=420, **PLOTLY_LAYOUT)
        st.plotly_chart(fig2, use_container_width=True)

    # Risk distribution histogram
    fig3 = px.histogram(
        df, x="risk_score", nbins=40,
        color="priority",
        color_discrete_map=PRIORITY_COLORS,
        title="Risk Score Distribution by Priority",
        labels={"risk_score": "Risk Score", "count": "Alerts"},
        opacity=0.85,
    )
    fig3.update_layout(barmode="stack", **PLOTLY_LAYOUT)
    st.plotly_chart(fig3, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: RECOMMENDATIONS
# ══════════════════════════════════════════════════════════════════════════════
elif page_key == "Recommendations":
    st.markdown("## 💡 Automated Response Recommendations")
    st.caption("Playbook-driven actions for P1 and P2 alerts")

    high = df[df["priority"].isin(["P1", "P2"])].sort_values("risk_score", ascending=False).head(30)

    if high.empty:
        st.info("No P1/P2 alerts in current dataset.")
    else:
        for _, row in high.iterrows():
            p = row.get("priority", "P4")
            score = row.get("risk_score", 0)
            atype = row.get("alert_type", "Unknown")
            ip = row.get("source_ip", "")
            tech = row.get("mitre_technique", "Unknown")
            rec = row.get("recommendation", "No recommendation available.")
            bc = PRIORITY_COLORS.get(p, "#666")

            with st.expander(f"{p} · {atype} · Score {score:.1f} · {ip}"):
                st.markdown(f"""
                <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
                  <span style="background:{bc}22;color:{bc};border:1px solid {bc};
                               border-radius:6px;padding:3px 10px;font-size:0.8rem;font-weight:700;">{p}</span>
                  <span style="background:#1e293b;color:#94a3b8;border:1px solid #334155;
                               border-radius:6px;padding:3px 10px;font-size:0.8rem;font-family:monospace;">{tech}</span>
                </div>
                <div style="color:#f1f5f9;line-height:1.6;">{rec}</div>
                """, unsafe_allow_html=True)
