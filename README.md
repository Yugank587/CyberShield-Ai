# 🛡️ CyberShield AI

**AI-Based Cybersecurity Threat Detection and Monitoring System**

CyberShield AI is a web-based cybersecurity platform developed as a **BCA Final-Year Project**. It combines **machine-learning analysis of CIC-IDS2017 flow records, live packet capture, and alert management** to help investigate suspicious network activity.

## 🚀 Key Features

- 🔐 User registration, login, and secure authentication with interactive password strength checks
- 🎨 Light mode (default) and Obsidian Dark mode with persistent theme toggle
- 🧭 Collapsible SOC workspace sidebar, responsive mobile drawer, and `Ctrl+K` command palette
- 🤖 AI/ML-based network threat detection across 77 CIC-IDS2017 flow features
- 📊 Drag-and-drop CSV, TSV, JSON/JSONL, Excel, Parquet, and structured-log flow analysis with interactive charts, sortable candidate tables, and CSV export
- 🌐 Live network packet monitoring using Scapy with a real-time Canvas packet-rate sparkline, protocol filtering, and pause/resume stream controls
- 🚨 Structured alert triage with quick-filter tabs and a slide-over drawer displaying parsed representative flow samples
- 📈 Executive security dashboard and printable/exportable analysis reports with run trend visualizations
- 🗄️ SQLite database for users, analyses, and alerts
- 🛡️ CSRF protection, baseline security headers, and salted password hashing

## 🧠 Machine learning and evaluation

The bundled multiclass Random Forest expects **77 CIC-IDS2017 flow features**. Training reports two complementary evaluations before fitting the saved model on all available labeled files:

- A duplicate-aware, stratified holdout keeps every class represented in both training and evaluation. Its records come from the same capture files, so it measures within-capture performance—not generalization to independent networks or capture days.
- A complete-source-file holdout measures cross-capture generalization. CIC-IDS2017 attack families are often unique to one file, so labels absent from the source-file training split cannot be learned there; the report calls these out explicitly. The current Tuesday challenge has already been inspected during development, so it is **not a blind final test**.

After training, inspect [`models/model_evaluation.json`](models/model_evaluation.json). The stratified split groups exact duplicate feature rows and removes conflicting duplicate rows, but similar flows from the same capture may still occur on both sides. Class-wise sampling caps mean weighted metrics do not represent natural network prevalence. Neither evaluation is external validation or proves performance on unseen networks, modern traffic, or attack variants.

In the current report, the class-covered within-capture test has **92.1% balanced accuracy**, **91.1% macro F1**, and **99.9% attack recall**. The Tuesday whole-file challenge has only **1.5% attack recall** because `FTP-Patator` and `SSH-Patator` do not occur in its training files. These results measure different tasks and must not be compared as if the score increase proves better cross-network detection. The Tuesday challenge has also been inspected during development, so it is not a blind final test.

On that inspected Tuesday challenge, the provisional `0.20` review threshold raises attack recall to **98.3%** but precision is only **52.8%**; the `0.65` higher-score tier has **1.5% recall** and **19.4% precision**. These development-challenge metrics are not blind or independent validation, and should not be used to claim production detection performance.

The report includes attack-vs-benign precision, recall, and F1 in addition to attack-subtype metrics. Always inspect the whole-source result and per-class support alongside the stratified score; a stronger within-capture score does not establish cross-network reliability. Validate against new, independently collected and labeled captures before making that claim.

The UI's `predict_proba` values are **uncalibrated model scores**, not calibrated probabilities that an incident is malicious. Severity is a prioritization heuristic. Treat detections as investigation leads, not confirmed incidents.

### Provisional two-tier screening policy

The model sums the raw scores for all non-`BENIGN` classes. By default, scores of at least `0.20` are review candidates and scores of at least `0.65` are higher-score candidates. These are provisional screening thresholds—not calibrated probabilities—and the thresholds saved with the trained model are authoritative at inference time. Set `CYBERSHIELD_REVIEW_SCORE_THRESHOLD` and `CYBERSHIELD_HIGHER_SCORE_THRESHOLD` when training to change them; retrain to save a changed policy. Only higher-score candidates are eligible for persistent model alerts. Those alerts default off when `APP_ENV=production`; enabling them with `CYBERSHIELD_ENABLE_MODEL_ALERTS=true` does not make the detections validated or confirmed.

### Evaluate an independent labeled capture

Use the frozen model and saved thresholds on a **new, authorized, fully labeled flow table**. This command does not train or tune the model. Supply the actual capture duration and confirm that the file contains all flows from that period; otherwise a per-hour false-alert target is not meaningful. Its higher-score false-positive flow rate is a proxy for live per-flow alert volume, not grouped batch-alert counts. Any unscorable rows make the target status `not_evaluable`.

```powershell
.\.venv\Scripts\python.exe -m ml.evaluate_external `
  --dataset "C:\authorized-data\external-flows.csv" `
  --capture-hours 8 `
  --confirm-complete-capture `
  --label-column Label `
  --benign-label BENIGN `
  --max-false-alerts-per-hour 1 `
  --report "C:\authorized-data\external-evaluation.json"
```

The report includes dataset and model SHA-256 hashes, metrics for both saved tiers, per-attack-label recall, and whether the higher-score tier met the one-false-alert-per-hour target. The output path must not already exist. Review `not_met` or `not_evaluable` as failures to establish the target—not as a reason to tune on this same holdout. Use separate labeled development captures for any calibration, then evaluate once on a fresh holdout.

Batch analysis accepts CSV, TSV, JSON/JSONL, Excel (`.xlsx`), Parquet, and delimited `.log`/`.txt` tables when they contain the model's required flow-feature columns. Uploads are limited to 100 MB and 1,000,000 records; large JSON datasets should use JSON Lines. The model requires CIC-IDS2017-compatible flow features; it does not classify arbitrary file contents. Raw PCAP/PCAPNG and PDF files are not accepted because this application does not yet have a validated offline packet-to-flow exporter or PDF table extractor. Export captures to a compatible flow table before uploading.

The training script reads CIC-IDS2017 CSVs from `datasets/`. The large dataset files are intentionally not committed; obtain the dataset from its authorized source before retraining. The default holdout file must be present. To choose another source file, set `CYBERSHIELD_HOLDOUT_FILE` to its exact filename before running training.

```powershell
.\.venv\Scripts\python.exe -m ml.train_model
```

Print the saved summary with:

```powershell
.\.venv\Scripts\python.exe -m ml.show_model_evaluation
```

## 🌐 Live monitoring

Live monitoring uses Scapy and Npcap (Windows), in-memory aggregation capped at 500 active flows with bounded packet samples, and the same model for experimental live inference. Flow scoring and database writes run on a background worker behind a bounded 256-job queue so model latency does not block Scapy's packet callback. If the queue fills, inference jobs are dropped rather than delaying capture; the monitor exposes pending and dropped-job counters. This in-process queue and in-memory state are not a durable or multi-process capture architecture; use one app process for a local/demo sensor and design an external queue/state service before scaling out. Start the app with packet-capture permissions and select the adapter carrying the traffic. Packet capture availability and ML inference availability are separate: the UI reports capture failures and inference errors independently.

Raw packets are not directly passed to the CIC-IDS2017 model. Live flow features are approximations derived from observed packets and are **not equivalent to CICFlowMeter output**. Live inference should therefore be treated as experimental until validated against representative labeled packet captures. Do not monitor networks without authorization.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend & ML |
| Flask | Web framework |
| Flask-SQLAlchemy | Database |
| Flask-Login | Authentication |
| Scapy | Network monitoring |
| Scikit-learn | Machine Learning |
| Waitress | Windows production WSGI server |
| Pandas / NumPy | Data processing |
| SQLite | Database |
| HTML / CSS / JavaScript | Frontend |
| Npcap | Packet capture |

## 🧭 Architecture

```mermaid
flowchart LR
    Browser --> Flask["Flask routes and authentication"]
    Flask --> Inference["Structured flow-file inference"]
    Inference --> Model["Saved scikit-learn pipeline"]
    Model --> Results["Analysis results and alerts"]
    Scapy["Scapy / Npcap"] --> Flows["Bounded live-flow aggregation"]
    Flows --> Features["Approximate live features"]
    Features --> Queue["Bounded inference queue"]
    Queue --> Model
    Flask --> Database["SQLAlchemy / SQLite"]
    Results --> Database
```

Batch structured-file analysis and live capture share the saved model, but live packet-derived features are a separate approximation path and need their own validation.

## 📁 Project Structure

```text
CyberShield-AI/
├── app.py
├── extensions.py
├── requirements.txt
├── ml/
│   ├── evaluation.py
│   ├── evaluate_external.py
│   ├── inference.py
│   ├── scoring.py
│   ├── show_model_evaluation.py
│   ├── train_model.py
├── tests/
├── models/
│   ├── cybershield_model.joblib
│   └── model_evaluation.json
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── analysis.html
│   ├── alerts.html
│   ├── reports.html
│   └── monitor.html
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── app.js
├── datasets/
└── README.md
```

## ▶️ Run locally (Windows)

1. Install **Python 3.11 or later** and Git. Clone the repository (you must have access to this private repository):

   ```powershell
   git clone https://github.com/Yugank587/CyberShield-Ai.git
   cd CyberShield-Ai
   ```

2. Create a virtual environment and install the dependencies:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

   If PowerShell blocks activation, use the virtual environment's Python directly:

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

3. Create your local settings file:

   ```powershell
   Copy-Item .env.example .env
   ```

   Local development generates a temporary secret if the example placeholder is unchanged (sessions will be invalidated when the app restarts). For production, set `APP_ENV=production` and replace `SECRET_KEY` with a persistent random value. You can generate one with:

   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

4. Run automated tests:

   ```powershell
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

5. Start the development app:

   ```powershell
   python app.py
   ```

   If you skipped activation, run `.\.venv\Scripts\python.exe app.py` instead.

6. Open **http://127.0.0.1:5000** in your browser and register an account.

The app creates its local SQLite database automatically. For live packet monitoring on Windows, install **Npcap** with **WinPcap API-compatible Mode** and run the app with the permissions required to capture traffic. On the Live Monitor page, select the adapter actually carrying traffic. The CIC-IDS2017 CSV files are not included; add them to `datasets/` if you want to retrain the model.

## 🚀 Production deployment

The built-in Flask development server is for local development only. On Windows, install the declared Waitress dependency and run behind a TLS-terminating reverse proxy. Generate a secret once, store it securely, and configure that same value in the service environment before each start:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

```powershell
$env:APP_ENV = "production"
$env:DATABASE_URL = "sqlite:///cybersecurity.db"
waitress-serve --listen=127.0.0.1:5000 app:app
```

Set the `SECRET_KEY` environment variable from your secret manager; do not regenerate it on every start. Keep the application bound to localhost behind the proxy, enable HTTPS there, and back up the database. Production mode refuses missing, short, or known placeholder secrets and marks session cookies `Secure`, `HttpOnly`, and `SameSite=Lax`. The app adds baseline browser security headers; review them and the reverse-proxy configuration before public exposure. SQLite is appropriate for a local/demo deployment; choose and configure a managed database for multi-user production workloads.

## 🧪 Test coverage

The standard-library `unittest` suite checks authentication and redirect behavior, authorization boundaries, security headers, monitor capture errors, configuration safeguards, model feature compatibility, and metric reporting. It does not replace end-to-end testing against real labeled PCAPs or security review.

## 🎓 Project Purpose

CyberShield AI demonstrates how **Artificial Intelligence and Network Security** can be combined to build a cybersecurity monitoring prototype for investigating potential network threats.

## Development Acknowledgment

GitHub Copilot was used as an AI coding assistant during development. Copilot is not part of the running application or its detection pipeline.

## 🔮 Future Enhancements

- Advanced threat intelligence
- Improved real-time ML detection
- Automated incident response
- Advanced network analytics
- Audit logging
- User profile and system settings
- Scheduled report exports and notifications
