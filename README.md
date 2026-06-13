# 🩸 PhantomTrace

> **Attacks that hide in plain sight.**

PhantomTrace is a red-team **benchmark generator** for threat-detection software.
It produces a labeled dataset of **220 process-log rows** in which **exactly 20**
are malicious — but no single malicious line looks suspicious on its own. The
attack lives in the *sequence*, and each malicious row has a near-identical
**benign twin** elsewhere in the set to bait false positives.

It's built to stress-test detectors that work line-by-line (regex, allowlists,
per-command heuristics) by forcing them to reason about behaviour over time.

## What it generates

For any scenario (e.g. `ransomware`, `crypto miner`, `lateral movement`,
`data exfiltration`) and OS (`linux` / `windows`), PhantomTrace produces:

| Artifact | Purpose |
| --- | --- |
| `attack_<scenario>_scored.csv` | `process_name, command_line` — hand to the Blue Team to score |
| `attack_<scenario>_labeled.csv` | adds the `label` column — your records |
| `attack_<scenario>_ground_truth.txt` | the 20 malicious commands in order — submit to judges |
| `attack_<scenario>_story.txt` | judge-facing narrative + sequences |

Plus a **kill-chain timeline** and **attack-story** view in the UI.

### Core design ideas
- **Sequence-based evasion** — 20 malicious commands split into 3–5 multi-step
  sequences; every single step looks like normal admin/dev work.
- **Twin-trap** — each malicious row has a benign twin (same process, same flags,
  different path/host) to measure the detector's false-positive rate.
- **No IOC artifacts** — avoids well-known indicator strings so the benchmark
  measures *behavioural* detection, not string matching.

## Run it

```bash
python3 -m streamlit run app.py
```

- **Mock (offline)** mode needs no API key and never fails — best for demos.
- **Live (Azure OpenAI)** mode generates fresh datasets via your deployment.

### CLI (no UI)

```bash
python3 generator.py --scenario "ransomware" --mock
python3 generator.py --scenario "ransomware" --api azure --key ...
```

## Configuring Azure OpenAI credentials

Credentials are **never hardcoded**. PhantomTrace reads them from, in order:

1. `.streamlit/secrets.toml` — `[azure]` section
2. Environment variables — `AZURE_OPENAI_KEY`, `AZURE_OPENAI_ENDPOINT`,
   `AZURE_DEPLOYMENT`, `AZURE_API_VERSION`

To set up:

```bash
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
# then edit secrets.toml with your real values
```

`secrets.toml` and `.env` are gitignored and will never be committed.

## ⚠️ Authorized use only

PhantomTrace generates **synthetic log samples** for authorized, closed-lab
blue-team benchmarking. The commands are never executed — they are test rows
used to score a detector's accuracy. Do not use it against systems you do not
own or are not authorized to test.
