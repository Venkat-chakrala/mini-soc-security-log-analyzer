# Mini SOC — Security Log Analyzer

A beginner-friendly, rule-based Security Operations Center (SOC) dashboard. It analyzes authentication logs and flags potential brute-force patterns based on repeated failed logins from the same source IP within a configurable time window.

## Features

- Built-in synthetic demo data
- Upload your own authentication-log CSV
- Configurable failed-login threshold and time window
- Potential brute-force alerts by source IP
- Login outcome and event timeline charts
- Top source IP summary
- Download alert and normalized-log CSV reports

## Technology

Python, Streamlit, Pandas, Plotly, CSV.

## Project structure

```text
Mini_SOC_Analyzer/
├── app.py
├── detector.py
├── sample_logs.csv
├── requirements.txt
└── README.md
```

## Run locally (Windows)

1. Install Python 3.10 or newer.
2. Open Command Prompt in this folder.
3. Create a virtual environment:

   ```bash
   py -m venv .venv
   .venv\Scripts\activate
   ```

4. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

5. Start the app:

   ```bash
   streamlit run app.py
   ```

6. Open the local URL shown in the terminal (normally `http://localhost:8501`).

## Deploy free on Streamlit Community Cloud

1. Create or sign in to GitHub.
2. Create a **public** repository, for example `mini-soc-log-analyzer`.
3. Upload `app.py`, `detector.py`, `sample_logs.csv`, `requirements.txt`, and `README.md` to the repository root.
4. Open https://share.streamlit.io/ and sign in with GitHub.
5. Select **Create app**, choose the repository, branch `main`, and main file path `app.py`.
6. Select **Deploy**. Wait for the build to finish, then copy your app URL.

No API key or secrets are required.

## CSV format

The uploaded CSV must contain these columns:

| Column | Meaning | Example |
|---|---|---|
| `timestamp` | Date/time of event | `2026-12-08 09:03:00` |
| `ip_address` | Source IP | `203.0.113.10` |
| `username` | Account name | `admin` |
| `status` | `success` or `failed` | `failed` |

See `sample_logs.csv` for a small example. The app also accepts common alternate column names such as `time`, `ip`, `user`, and `result`.

## Detection logic

For each source IP, the analyzer sorts failed-login events by timestamp and uses a sliding time window. If the number of failures inside any configured window reaches the threshold, it creates an alert.

Example: with a threshold of 5 and a 10-minute window, 5 failed logins from the same IP inside 10 minutes trigger a potential brute-force alert.

## Important limitations and responsible use

- This is an educational prototype, not a production SIEM or a replacement for an organization's security monitoring tools.
- It analyzes only the log data supplied to it. It does not collect live logs, scan networks, block IPs, or access accounts.
- Repeated failed logins are suspicious indicators, not proof of malicious activity. Legitimate users may mistype passwords, and IP addresses may represent shared networks or proxies.
- Use only logs you are authorized to access. Remove or anonymize personal data before uploading.
- Built-in demo IPs are from documentation-only address ranges and are not real attacker addresses.
