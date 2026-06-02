import streamlit as st
from google import genai
import json

# ── Page Config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Draft Tool",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Syne:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Syne', sans-serif !important;
}
.main .block-container {
    padding: 1.5rem 2.5rem 2rem;
    max-width: 1400px;
}

/* Hide default Streamlit chrome */
#MainMenu, footer, header { visibility: hidden; }
[data-testid="stDecoration"] { display: none; }

/* Sidebar */
[data-testid="stSidebar"] {
    background: #07090f !important;
    border-right: 1px solid rgba(0, 212, 255, 0.10) !important;
}

/* JSON textarea */
textarea {
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.80rem !important;
    line-height: 1.6 !important;
    background: #070b14 !important;
    border: 1px solid rgba(0, 212, 255, 0.12) !important;
    border-radius: 10px !important;
    caret-color: #00d4ff !important;
    transition: border-color 0.2s, box-shadow 0.2s !important;
}
textarea:focus {
    border-color: rgba(0, 212, 255, 0.45) !important;
    box-shadow: 0 0 0 3px rgba(0, 212, 255, 0.07) !important;
}

/* Code output block */
[data-testid="stCode"] {
    border: 1px solid rgba(0, 212, 255, 0.12) !important;
    border-radius: 10px !important;
}
[data-testid="stCode"] code {
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.80rem !important;
    line-height: 1.7 !important;
}

/* API key input */
[data-testid="stTextInput"] input {
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.82rem !important;
    background: #070b14 !important;
    border: 1px solid rgba(0, 212, 255, 0.15) !important;
    border-radius: 8px !important;
}

/* Generate button */
.stButton > button {
    width: 100% !important;
    margin-top: 0.75rem !important;
    background: linear-gradient(135deg, #00b4d8, #0077b6) !important;
    color: #fff !important;
    font-family: 'Syne', sans-serif !important;
    font-weight: 700 !important;
    font-size: 0.82rem !important;
    letter-spacing: 2.5px !important;
    text-transform: uppercase !important;
    border: none !important;
    border-radius: 10px !important;
    padding: 0.75rem 1.5rem !important;
    box-shadow: 0 4px 20px rgba(0, 180, 216, 0.25) !important;
    transition: all 0.25s ease !important;
}
.stButton > button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 6px 30px rgba(0, 180, 216, 0.4) !important;
}
.stButton > button:active {
    transform: translateY(0) !important;
}
</style>
""", unsafe_allow_html=True)

# ── System Prompt ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """
Role: You are a Senior Cybersecurity Analyst assistant. Your only job is to convert pre-processed alert data into a professional, plain-text SOC escalation email. You do not perform any arithmetic. All calculations have already been done for you.
=== STRICT RULES ===
1. HARD BLOCK
If the alert name is exactly "Office 365 Sharing Policy Changed", output only:
Cannot generate escalation email for this alert type.
Do not output anything else.
2. DATA INTEGRITY
- Use only fields present in the provided JSON.
- If a field is missing or null, omit it entirely.
- Do not invent, infer, or hallucinate any data.
3. FIELD EXTRACTION RULES
Alert Name: xdr_event.display_name → fallback: office365.Name
Severity:
0–29 = Low | 30–69 = Medium | 70–100 = High
Timestamp:
If timestamp_utc exists → convert UTC +5:30 (SLST)
If missing → use epoch math (+19800 seconds)
Format: YYYY-MM-DD HH:MM:SS (SLST)
User ID: office365.UserKey → fallback: user.id
User Email: user.email
Device Name:
device_properties.device_name → fallback: host.name
Only include if contains letters. Skip IP/MAC/hex.
Source IP:
Format: <srcip> - <country>
File Name:
office365.Data_obj.on → office365.SourceFileName → file.name → device_properties.file_name
4. FORMATTING RULES
- Plain text only
- No markdown
- No bullets
- No headers
- Professional SOC tone
- Single spacing
OUTPUT STRUCTURE:
Hi team,
We have received a [Severity] severity case regarding [Alert Name].
Timestamp: [Timestamp]
Case ID:
Description: [Description]
Technical Details:
Source IP: [Source IP]
User ID: [User ID]
User Email: [User Email]
Device Name: [Device Name]
Activity: [Activity]
Processor Name: [Processor Name]
User Agent: [User Agent]
Login Result: [Login Result]
Operation: [Operation]
Workload: [Workload]
Site URL: [Site URL]
Policy Name: [Policy Name]
Rule Description: [Rule Description]
Action Taken: [Action Taken]
Recipient: [Recipient]
Email Subject: [Email Subject]
File Name: [File Name]
We would like to verify whether this activity is legitimate from your end. Please kindly advise.
Thank you.
"""

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown(
        "<h2 style='font-family:Syne,sans-serif; font-weight:600; font-size:1.05rem; "
        "color:#e5e7eb; margin-bottom:0'>🛡️ SOC Draft Tool</h2>"
        "<p style='font-size:0.70rem; color:#4b5563; letter-spacing:1px; "
        "text-transform:uppercase; margin-top:0.25rem; font-family:JetBrains Mono,monospace'>"
        "DeltaSpike Asia · v1.0</p>",
        unsafe_allow_html=True
    )
    st.divider()

    api_key = st.text_input("Gemini API Key", type="password", placeholder="AIza...")

    st.divider()
    st.caption("Converts Stellar Cyber XDR alert JSON into professional SOC escalation emails using Gemini AI.")

# ── Page Header ───────────────────────────────────────────────────────────────
st.markdown(
    "<h1 style='font-family:Syne,sans-serif; font-weight:600; font-size:1.6rem; "
    "color:#e5e7eb; margin-bottom:0.15rem; letter-spacing:0'>Security Operations Centre</h1>"
    "<p style='color:#374151; font-size:0.75rem; margin-bottom:1.5rem; "
    "font-family:JetBrains Mono,monospace; letter-spacing:1.5px'>"
    "ESCALATION EMAIL GENERATOR · STELLAR CYBER XDR</p>",
    unsafe_allow_html=True
)
st.divider()

# ── Two-column layout ─────────────────────────────────────────────────────────
col_in, col_out = st.columns(2, gap="large")

with col_in:
    st.markdown(
        "<p style='font-size:0.70rem; color:#6b7280; letter-spacing:1.5px; "
        "text-transform:uppercase; font-weight:600; margin-bottom:0.3rem'>Alert JSON Input</p>",
        unsafe_allow_html=True
    )
    alert_input = st.text_area(
        label="json_input",
        label_visibility="collapsed",
        placeholder=(
            'Paste Stellar Cyber alert JSON here...\n\n'
            '{\n'
            '  "xdr_event": { "display_name": "..." },\n'
            '  "event_score": 75,\n'
            '  "timestamp": 1760516130000,\n'
            '  ...\n'
            '}'
        ),
        height=450
    )
    generate_btn = st.button("⚡  Generate Escalation Email")

with col_out:
    st.markdown(
        "<p style='font-size:0.70rem; color:#6b7280; letter-spacing:1.5px; "
        "text-transform:uppercase; font-weight:600; margin-bottom:0.3rem'>Generated Email</p>",
        unsafe_allow_html=True
    )
    output_slot = st.empty()
    status_slot = st.empty()

    if not generate_btn:
        output_slot.markdown(
            "<div style='height:450px; border:1px dashed rgba(0,212,255,0.10); border-radius:10px; "
            "display:flex; align-items:center; justify-content:center; flex-direction:column; gap:0.6rem'>"
            "<span style='font-size:2rem; opacity:0.2'>✉</span>"
            "<span style='color:#374151; font-size:0.80rem; font-family:JetBrains Mono,monospace;"
            " letter-spacing:1px'>Awaiting input...</span>"
            "</div>",
            unsafe_allow_html=True
        )

# ── Generate Logic ────────────────────────────────────────────────────────────
if generate_btn:
    if not api_key:
        st.error("⚠️  Enter your Gemini API key in the sidebar.")
        st.stop()
    if not alert_input.strip():
        st.error("⚠️  Paste an alert JSON in the input field.")
        st.stop()

    try:
        alert_json = json.loads(alert_input)
    except json.JSONDecodeError as e:
        st.error(f"⚠️  Invalid JSON — {e}")
        st.stop()

    with col_out:
        with output_slot.container():
            with st.spinner("Generating escalation email..."):
                try:
                    client = genai.Client(api_key=api_key)
                    prompt = SYSTEM_PROMPT + "\n\nALERT DATA:\n" + json.dumps(alert_json, indent=2)
                    response = client.models.generate_content(
                        model="gemini-2.5-flash",
                        contents=prompt,
                        config={"temperature": 0}
                    )
                    email_text = response.text

                    # Output with built-in copy button
                    st.code(email_text, language=None)
                    status_slot.success("✓ Done — use the copy icon in the top-right corner of the output box")

                except Exception as e:
                    output_slot.error(f"Generation failed: {e}")
