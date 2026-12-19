
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import tempfile
from pathlib import Path

from src.packet_analyzer import analyze_pcap

st.set_page_config(
    page_title="NetSentry | Network Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded"
)

BG = "#090D19"
PANEL = "#11182A"
BORDER = "#25314A"
PURPLE = "#9B7CFF"
CYAN = "#50DDF5"
GREEN = "#54D6A0"
TEXT = "#EAF0FF"
MUTED = "#8491AB"

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #090D19;
    --panel: #11182A;
    --border: #25314A;
    --purple: #9B7CFF;
    --cyan: #50DDF5;
    --green: #54D6A0;
    --text: #EAF0FF;
    --muted: #8491AB;
}

.stApp {
    background:
      radial-gradient(ellipse at 80% 0%, #211942 0%, transparent 32%),
      #090D19;
    color: var(--text);
    font-family: 'Manrope', sans-serif;
}

[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stSidebar"] {
    background: #0C1221;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] > div {
    padding-top: 2rem;
}

.block-container {
    max-width: 1750px;
    padding: 2rem 2.6rem 3rem;
}

.brand {
    font-size: 25px;
    font-weight: 800;
    letter-spacing: 2px;
    color: var(--text);
}

.brand-symbol {
    color: var(--purple);
}

.side-caption {
    color: #75839D;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 2px;
    margin-top: 30px;
}

.status {
    color: var(--green);
    font-family: 'DM Mono', monospace;
    font-size: 11px;
    padding: 10px 12px;
    background: #10251F;
    border: 1px solid #24533E;
    border-radius: 8px;
}

.topline {
    color: var(--cyan);
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 3px;
}

.main-title {
    color: var(--text);
    font-size: 34px;
    font-weight: 800;
    margin-top: 8px;
}

.sub-title {
    color: var(--muted);
    font-size: 13px;
    margin-bottom: 24px;
}

.metric {
    background: linear-gradient(145deg, #18213A, #101729);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px;
    min-height: 135px;
    box-shadow: 0 10px 35px #00000018;
}

.metric-label {
    color: var(--muted);
    font-size: 10px;
    letter-spacing: 1.5px;
    font-weight: 700;
}

.metric-value {
    color: var(--text);
    font-family: 'DM Mono', monospace;
    font-size: 30px;
    font-weight: 500;
    margin-top: 13px;
}

.metric-foot {
    color: var(--cyan);
    font-size: 11px;
    margin-top: 5px;
}

.section-title {
    font-size: 16px;
    font-weight: 700;
    color: var(--text);
    margin: 12px 0 13px;
}

.panel {
    background: linear-gradient(145deg, #141D31, #101728);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
}

.panel-heading {
    color: var(--text);
    font-size: 14px;
    font-weight: 700;
}

.panel-caption {
    color: var(--muted);
    font-size: 11px;
    margin-top: 4px;
}

.alert-box {
    background: #291B27;
    border: 1px solid #713B59;
    border-radius: 10px;
    padding: 13px;
    margin: 10px 0;
}

.alert-high {
    color: #FF829B;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    font-weight: 500;
}

.alert-text {
    color: var(--text);
    font-size: 12px;
    margin-top: 6px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
}

.stButton button, .stDownloadButton button {
    background: #211D40;
    border: 1px solid #5A4B91;
    color: #D9CEFF;
    border-radius: 8px;
    font-weight: 600;
}

.stButton button:hover, .stDownloadButton button:hover {
    background: #33275F;
    border-color: var(--purple);
    color: white;
}

.stRadio label, .stSelectbox label, .stFileUploader label {
    color: var(--muted) !important;
}

hr {
    border-color: var(--border);
}

footer {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)


# SIDEBAR

with st.sidebar:
    st.markdown(
        '<div class="brand"><span class="brand-symbol">◈</span> NETSENTRY</div>',
        unsafe_allow_html=True
    )

    st.markdown('<div class="side-caption">WORKSPACE</div>',
                unsafe_allow_html=True)

    page = st.radio(
        "Navigation",
        ["Overview", "Packet Explorer", "Threat Monitor",
         "Reports", "Settings"],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown('<div class="side-caption">ENGINE STATUS</div>',
                unsafe_allow_html=True)

    st.markdown(
        '<div class="status">● ANALYZER READY</div>',
        unsafe_allow_html=True
    )

    st.markdown("<br>", unsafe_allow_html=True)
    st.caption("Analysis engine · Scapy")
    st.caption("Capture mode · Offline PCAP")
    st.caption("NetSentry · Network Intelligence")


# HEADER

st.markdown(
    '<div class="topline">NETWORK INTELLIGENCE / SECURITY OPERATIONS</div>',
    unsafe_allow_html=True
)

st.markdown(
    f'<div class="main-title">{page}</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="sub-title">Network visibility, packet inspection and threat analysis</div>',
    unsafe_allow_html=True
)


# CAPTURE INPUT

with st.expander("◈  CAPTURE SOURCE", expanded=False):
    uploaded = st.file_uploader(
        "Import a network capture",
        type=["pcap", "pcapng"]
    )

    st.caption("Upload a PCAP/PCAPNG file or use the included sample capture.")

sample_path = Path("samples/sample.pcap")
capture_path = None
temp_path = None

if uploaded:
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as temp:
        temp.write(uploaded.getvalue())
        temp_path = temp.name
        capture_path = Path(temp_path)
elif sample_path.exists():
    capture_path = sample_path


# ANALYSIS

data = None

if capture_path:
    try:
        data = analyze_pcap(capture_path)
    except Exception as error:
        st.error(f"Capture analysis failed: {error}")

if data:

    rows = data["rows"]
    df = pd.DataFrame(rows)

    if page == "Overview":

        st.markdown('<div class="section-title">Network Overview</div>',
                    unsafe_allow_html=True)

        metrics = [
            ("TOTAL PACKETS", f'{data["total_packets"]:,}', "Capture frames"),
            ("IP PACKETS", f'{data["ip_packets"]:,}', "Analyzed packets"),
            ("TRAFFIC VOLUME", f'{data["total_bytes"] / 1024:.2f} KB', "Captured bytes"),
            ("THREAT ALERTS", f'{len(data["alerts"]):02d}', "Heuristic findings")
        ]

        cols = st.columns(4)

        for col, item in zip(cols, metrics):
            label, value, foot = item
            with col:
                st.markdown(f"""
                <div class="metric">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                    <div class="metric-foot">{foot}</div>
                </div>
                """, unsafe_allow_html=True)

        st.markdown('<div class="section-title">Traffic Intelligence</div>',
                    unsafe_allow_html=True)

        left, right = st.columns([1.15, 1])

        with left:
            st.markdown("""
            <div class="panel">
                <div class="panel-heading">Protocol Distribution</div>
                <div class="panel-caption">Traffic breakdown by protocol</div>
            </div>
            """, unsafe_allow_html=True)

            protocol_df = pd.DataFrame(
                data["protocols"].items(),
                columns=["Protocol", "Packets"]
            )

            fig = px.pie(
                protocol_df,
                names="Protocol",
                values="Packets",
                hole=0.68,
                color_discrete_sequence=[
                    PURPLE, CYAN, GREEN, "#FFB86B"
                ]
            )

            fig.update_traces(
                textposition="outside",
                textfont_color=TEXT
            )

            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color=TEXT,
                margin=dict(t=20, b=20, l=20, r=20),
                legend=dict(orientation="h", y=-0.12),
                height=300
            )

            st.plotly_chart(fig, use_container_width=True)

        with right:
            st.markdown("""
            <div class="panel">
                <div class="panel-heading">Top Destination IPs</div>
                <div class="panel-caption">Most frequently contacted destinations</div>
            </div>
            """, unsafe_allow_html=True)

            ip_df = pd.DataFrame(
                data["destinations"].most_common(8),
                columns=["IP", "Packets"]
            )

            fig = px.bar(
                ip_df,
                x="Packets",
                y="IP",
                orientation="h",
                color="Packets",
                color_continuous_scale=["#34305F", PURPLE]
            )

            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color=TEXT,
                coloraxis_showscale=False,
                margin=dict(t=15, b=15, l=10, r=15),
                height=300,
                yaxis=dict(autorange="reversed"),
                xaxis=dict(showgrid=True, gridcolor="#25314A")
            )

            st.plotly_chart(fig, use_container_width=True)

        st.markdown('<div class="section-title">Security Intelligence</div>',
                    unsafe_allow_html=True)

        alert_col, feed_col = st.columns([0.85, 1.4])

        with alert_col:
            st.markdown("""
            <div class="panel">
                <div class="panel-heading">Threat Monitor</div>
                <div class="panel-caption">Detection findings</div>
            </div>
            """, unsafe_allow_html=True)

            if data["alerts"]:
                for alert in data["alerts"]:
                    st.markdown(f"""
                    <div class="alert-box">
                        <div class="alert-high">● {alert["severity"]} ALERT</div>
                        <div class="alert-text">{alert["source"]}</div>
                        <div class="alert-text">{alert["message"]}</div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.success("No matching SYN scan pattern detected.")

        with feed_col:
            st.markdown("""
            <div class="panel">
                <div class="panel-heading">Recent Packet Activity</div>
                <div class="panel-caption">Latest analyzed packet records</div>
            </div>
            """, unsafe_allow_html=True)

            st.dataframe(
                df.tail(8),
                use_container_width=True,
                hide_index=True
            )

    elif page == "Packet Explorer":

        st.markdown('<div class="section-title">Packet Inspection</div>',
                    unsafe_allow_html=True)

        if df.empty:
            st.info("No IPv4 packet records are available in this capture.")
        else:
            selected = st.selectbox(
                "Filter protocol",
                ["ALL"] + sorted(df["Protocol"].unique().tolist())
            )

            filtered = df if selected == "ALL" else df[df["Protocol"] == selected]

            st.caption(f"{len(filtered)} packet records")
            st.dataframe(filtered, use_container_width=True, hide_index=True)

            st.download_button(
                "DOWNLOAD PACKET CSV",
                filtered.to_csv(index=False).encode(),
                "netsentry_packets.csv",
                "text/csv"
            )

    elif page == "Threat Monitor":

        st.markdown('<div class="section-title">Threat Detection Center</div>',
                    unsafe_allow_html=True)

        st.caption(
            "Heuristic detection based on SYN packets and distinct destination ports."
        )

        if data["alerts"]:
            for alert in data["alerts"]:
                st.markdown(f"""
                <div class="alert-box">
                    <div class="alert-high">● {alert["severity"]} SEVERITY</div>
                    <div class="alert-text">Source: {alert["source"]}</div>
                    <div class="alert-text">{alert["message"]}</div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("No matching SYN scan pattern detected.")

        st.markdown("**Detection rule**")
        st.write(
            "A source sending SYN packets to five or more distinct "
            "destination ports is flagged for investigation."
        )

        st.warning(
            "These are heuristic findings, not proof of malicious activity."
        )

    elif page == "Reports":

        st.markdown('<div class="section-title">Analysis Report</div>',
                    unsafe_allow_html=True)

        st.write("Capture summary")
        st.json({
            "total_packets": data["total_packets"],
            "ip_packets": data["ip_packets"],
            "total_bytes": data["total_bytes"],
            "protocols": dict(data["protocols"]),
            "alerts": data["alerts"]
        })

        st.dataframe(df, use_container_width=True, hide_index=True)

        st.download_button(
            "EXPORT FULL REPORT",
            df.to_csv(index=False).encode(),
            "netsentry_report.csv",
            "text/csv"
        )

    elif page == "Settings":

        st.markdown('<div class="section-title">System Configuration</div>',
                    unsafe_allow_html=True)

        st.markdown("""
        <div class="panel">
            <p><b>Application</b> &nbsp; NetSentry</p>
            <p><b>Packet engine</b> &nbsp; Scapy</p>
            <p><b>Dashboard</b> &nbsp; Streamlit</p>
            <p><b>Capture mode</b> &nbsp; Offline PCAP</p>
            <p><b>Interface theme</b> &nbsp; Dark</p>
            <p><b>Detection</b> &nbsp; SYN scan heuristic</p>
        </div>
        """, unsafe_allow_html=True)

else:
    st.warning(
        "No capture is available. Generate the sample capture or upload a PCAP file."
    )

st.markdown("---")
st.caption("NETSENTRY  /  NETWORK INTELLIGENCE  /  OFFLINE ANALYSIS")
