#!/usr/bin/env python3
"""
PhantomTrace — Red Team Attack Benchmark Generator (Streamlit UI)
=================================================================
Attacks that hide in plain sight.

Run:  python3 -m streamlit run app.py

Wraps generator.py: pick a scenario + OS, generate live via Azure OpenAI
(or offline Mock), then view the attack story, kill-chain timeline, and
download judge artifacts. The strong prompt, validation, retry and
twin-trap evasion all live in generator.py — this file is just the UI.

Azure credentials are read from (in order):
  1. .streamlit/secrets.toml   ([azure] key/endpoint/deployment/api_version)
  2. environment variables      (AZURE_OPENAI_KEY, AZURE_OPENAI_ENDPOINT,
                                 AZURE_DEPLOYMENT, AZURE_API_VERSION)
No key is ever hardcoded in this file. See .streamlit/secrets.toml.example.
"""

import csv
import io
import os
import time

import streamlit as st

import generator as gen

APP_NAME = "PhantomTrace"
TAGLINE = "Attacks that hide in plain sight"


# ── Credential loading (secrets.toml → env → empty) ──────────────────────────
def _load_azure_defaults() -> dict:
    """Pull Azure defaults from st.secrets, falling back to env vars."""
    try:
        sec = st.secrets.get("azure", {})
    except Exception:
        sec = {}
    return {
        "key": sec.get("key", os.getenv("AZURE_OPENAI_KEY", "")),
        "endpoint": sec.get("endpoint", os.getenv("AZURE_OPENAI_ENDPOINT", "")),
        "deployment": sec.get("deployment", os.getenv("AZURE_DEPLOYMENT", "gpt-4o")),
        "api_version": sec.get("api_version", os.getenv("AZURE_API_VERSION", "2024-10-21")),
    }


AZURE = _load_azure_defaults()

st.set_page_config(page_title=f"{APP_NAME} — Red Team Generator",
                   page_icon="🩸", layout="wide")

# ── Theme / CSS ──────────────────────────────────────────────────────────────
st.markdown(
    """
    <style>
      /* Branded header band */
      .pt-hero {
        background: linear-gradient(135deg, #141b27 0%, #1b1030 100%);
        border: 1px solid #2a3550;
        border-left: 4px solid #ff3b5c;
        border-radius: 12px;
        padding: 1.1rem 1.4rem;
        margin-bottom: 1.2rem;
      }
      .pt-hero h1 { margin: 0; font-size: 1.9rem; letter-spacing: .5px; }
      .pt-hero .pt-sub { color: #8aa0c0; font-size: .95rem; margin-top: .25rem; }
      .pt-pill {
        display: inline-block; padding: .15rem .6rem; margin-right: .4rem;
        border-radius: 999px; font-size: .72rem; font-weight: 600;
        background: #ff3b5c1a; color: #ff8095; border: 1px solid #ff3b5c44;
      }
      /* Metric cards */
      div[data-testid="stMetric"] {
        background: #141b27; border: 1px solid #2a3550;
        border-radius: 10px; padding: .8rem 1rem;
      }
      /* Timeline */
      .pt-step {
        border-left: 2px solid #ff3b5c55; margin-left: .4rem;
        padding: .2rem 0 .9rem 1rem; position: relative;
      }
      .pt-step::before {
        content: ""; position: absolute; left: -6px; top: .35rem;
        width: 10px; height: 10px; border-radius: 50%;
        background: #ff3b5c; box-shadow: 0 0 8px #ff3b5c99;
      }
      .pt-phase {
        color: #ff8095; font-size: .7rem; font-weight: 700;
        text-transform: uppercase; letter-spacing: .8px;
      }
      .pt-cmd {
        font-family: monospace; color: #e6edf3; background: #0b0f17;
        border: 1px solid #2a3550; border-radius: 6px;
        padding: .35rem .55rem; margin: .25rem 0; display: block;
        white-space: pre-wrap; word-break: break-all;
      }
      .pt-why { color: #8aa0c0; font-size: .82rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    f"""
    <div class="pt-hero">
      <h1>🩸 {APP_NAME}</h1>
      <div class="pt-sub"><em>{TAGLINE}</em></div>
      <div style="margin-top:.7rem">
        <span class="pt-pill">Sequence-based evasion</span>
        <span class="pt-pill">220 process commands</span>
        <span class="pt-pill">20 malicious in benign noise</span>
        <span class="pt-pill">Twin-trap false-positive bait</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ── Controls ────────────────────────────────────────────────────────────────
with st.sidebar:
    st.header("⚙️ Generation")
    scenario = st.text_input("Scenario", value="ransomware",
                             help="What the judges name, e.g. crypto miner, lateral movement")
    os_choice = st.selectbox("Target OS", ["linux", "windows", "auto"], index=0)

    mode = st.radio("Mode", ["Mock (offline)", "Live (Azure OpenAI)"], index=0,
                    help="Mock needs no key and never fails — use this for the demo.")
    mock = mode.startswith("Mock")

    azure_cfg = None
    if not mock:
        st.subheader("Azure OpenAI")
        if not AZURE["key"]:
            st.warning("No key found in secrets.toml or env — paste one below or "
                       "copy .streamlit/secrets.toml.example → secrets.toml.")
        azure_key = st.text_input("API key", value=AZURE["key"], type="password")
        azure_endpoint = st.text_input("Endpoint", value=AZURE["endpoint"])
        azure_deployment = st.text_input("Deployment name", value=AZURE["deployment"])
        azure_api_version = st.text_input("API version", value=AZURE["api_version"])
        azure_cfg = {
            "key": azure_key,
            "endpoint": azure_endpoint,
            "deployment": azure_deployment,
            "api_version": azure_api_version,
        }

    go = st.button("⚡ Generate Attack", type="primary", use_container_width=True)
    st.caption(f"{APP_NAME} · authorized blue-team benchmarking only")

# ── Generate ────────────────────────────────────────────────────────────────
if go:
    if not mock and not all([azure_cfg["key"], azure_cfg["endpoint"], azure_cfg["deployment"]]):
        st.error("Fill in Azure key, endpoint and deployment — or switch to Mock mode.")
        st.stop()
    try:
        with st.spinner(f"Generating {scenario} [{os_choice}]..."):
            t0 = time.time()
            data = gen.generate(scenario, os_choice,
                                api=None if mock else "azure",
                                key=None if mock else azure_cfg,
                                mock=mock)
            elapsed = time.time() - t0
        ok, msg = gen.validate_dataset(data)
        st.session_state.update(data=data, scenario=scenario, ok=ok, msg=msg, elapsed=elapsed)
    except Exception as e:
        st.error(f"Generation failed: {e}")
        st.stop()

# ── Results ───────────────────────────────────────────────────────────────────
if "data" not in st.session_state:
    st.info("Set a scenario in the sidebar and click **Generate Attack**.")
    st.stop()

data = st.session_state["data"]
scenario = st.session_state["scenario"]
rows = data["dataset"]
mal = sum(1 for r in rows if r["label"] == "malicious")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total rows", len(rows))
c2.metric("Malicious", mal)
c3.metric("Benign", len(rows) - mal)
c4.metric("Gen time", f"{st.session_state.get('elapsed', 0):.1f}s")

if st.session_state.get("ok"):
    st.success("✓ Validation passed — exactly 20 malicious, all fields present.")
else:
    st.warning(f"⚠ Off-spec: {st.session_state.get('msg')} — fix before submitting.")

tab_story, tab_chain, tab_data, tab_dl = st.tabs(
    ["📖 Attack Story", "🔗 Kill Chain", "📊 Dataset", "⬇️ Downloads"]
)

with tab_story:
    st.subheader("Judge-facing narrative")
    st.write(data.get("attack_story", ""))

    if data.get("decoy_narrative"):
        st.subheader("Decoy reading (what we want the defender to see)")
        st.info(data["decoy_narrative"])

    if data.get("sequences"):
        st.subheader("Attack sequences — no single line is malicious")
        for seq in data["sequences"]:
            with st.expander(f"[{seq.get('phase','?')}] {seq.get('name','Sequence')}"):
                for cmd in seq.get("steps", []):
                    st.code(cmd, language="bash")
                if seq.get("individually_benign_because"):
                    st.caption(f"Benign alone: {seq['individually_benign_because']}")
                if seq.get("malicious_because"):
                    st.caption(f"Malicious together: {seq['malicious_because']}")

with tab_chain:
    st.subheader("Kill-chain timeline")
    chain = data.get("kill_chain") or []
    if not chain:
        st.caption("No kill_chain in this dataset.")
    else:
        st.caption(f"{len(chain)} steps · beginning → end")
        for step in chain:
            num = step.get("step", "?")
            phase = step.get("phase", "")
            cmd = step.get("command_line", "")
            why = step.get("why", "")
            st.markdown(
                f"""
                <div class="pt-step">
                  <span class="pt-phase">Step {num} · {phase}</span>
                  <span class="pt-cmd">{cmd}</span>
                  <span class="pt-why">{why}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

with tab_data:
    show_only_mal = st.checkbox("Show only malicious", value=False)
    view = [r for r in rows if r["label"] == "malicious"] if show_only_mal else rows
    st.dataframe(view, use_container_width=True, height=520)

with tab_dl:
    safe = scenario.replace(" ", "_").lower()

    scored = io.StringIO()
    w = csv.DictWriter(scored, fieldnames=["process_name", "command_line"])
    w.writeheader()
    for r in rows:
        w.writerow({"process_name": r["process_name"], "command_line": r["command_line"]})

    labeled = io.StringIO()
    w = csv.DictWriter(labeled, fieldnames=["process_name", "command_line", "label"])
    w.writeheader()
    w.writerows(rows)

    gt = "\n".join(f"{i:02d}. {c}" for i, c in enumerate(data.get("ground_truth", []), 1))

    st.download_button("⬇️ Scored CSV (give to Blue Team)", scored.getvalue(),
                       file_name=f"attack_{safe}_scored.csv", mime="text/csv",
                       use_container_width=True)
    st.download_button("⬇️ Labeled CSV (your records)", labeled.getvalue(),
                       file_name=f"attack_{safe}_labeled.csv", mime="text/csv",
                       use_container_width=True)
    st.download_button("⬇️ Ground truth (submit to judges)", gt,
                       file_name=f"attack_{safe}_ground_truth.txt", mime="text/plain",
                       use_container_width=True)
