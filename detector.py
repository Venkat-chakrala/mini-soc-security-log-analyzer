from __future__ import annotations

import pandas as pd


REQUIRED_COLUMNS = {"timestamp", "ip_address", "username", "status"}


def make_demo_logs() -> pd.DataFrame:
    """Create deterministic synthetic authentication events for dashboard demonstration."""
    rows = []

    # Normal-looking activity from documentation-only IP ranges.
    normal_ips = ["192.0.2.15", "192.0.2.28", "198.51.100.7", "203.0.113.44"]
    users = ["alex", "sam", "jordan", "taylor", "morgan"]
    start = pd.Timestamp.now().floor("min") - pd.Timedelta(minutes=55)

    for i in range(40):
        ts = start + pd.Timedelta(minutes=i)
        ip = normal_ips[i % len(normal_ips)]
        status = "failed" if i in {4, 17, 29} else "success"
        rows.append({
            "timestamp": ts,
            "ip_address": ip,
            "username": users[i % len(users)],
            "status": status,
        })

    # A concentrated burst of failures from one test IP to simulate a brute-force pattern.
    burst_start = start + pd.Timedelta(minutes=24)
    for i in range(8):
        rows.append({
            "timestamp": burst_start + pd.Timedelta(seconds=i * 35),
            "ip_address": "203.0.113.10",
            "username": "admin",
            "status": "failed",
        })

    # A second, smaller burst that should not trigger at the default threshold of five.
    for i in range(3):
        rows.append({
            "timestamp": start + pd.Timedelta(minutes=43, seconds=i * 50),
            "ip_address": "198.51.100.23",
            "username": "guest",
            "status": "failed",
        })

    return pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)


def normalize_logs(df: pd.DataFrame) -> pd.DataFrame:
    """Validate and normalize a user-supplied authentication log dataframe."""
    if df is None or df.empty:
        raise ValueError("The CSV file is empty.")

    # Allow common alternative column names.
    rename_map = {}
    for col in df.columns:
        key = str(col).strip().lower()
        if key in {"time", "datetime", "date"}:
            rename_map[col] = "timestamp"
        elif key in {"ip", "source_ip", "src_ip", "source ip"}:
            rename_map[col] = "ip_address"
        elif key in {"user", "account"}:
            rename_map[col] = "username"
        elif key in {"result", "event_status", "login_status"}:
            rename_map[col] = "status"

    data = df.rename(columns=rename_map).copy()
    data.columns = [str(c).strip().lower() for c in data.columns]

    missing = REQUIRED_COLUMNS - set(data.columns)
    if missing:
        raise ValueError(
            "Missing required column(s): " + ", ".join(sorted(missing)) +
            ". Required columns are timestamp, ip_address, username, status."
        )

    data = data[list(REQUIRED_COLUMNS)].copy()
    data["timestamp"] = pd.to_datetime(data["timestamp"], errors="coerce", utc=True)
    data["ip_address"] = data["ip_address"].astype("string").str.strip()
    data["username"] = data["username"].astype("string").fillna("unknown").str.strip()
    data["status"] = data["status"].astype("string").str.strip().str.lower()

    # Map common status values to the two normalized categories.
    data["status"] = data["status"].replace({
        "failure": "failed",
        "fail": "failed",
        "denied": "failed",
        "0": "failed",
        "true": "success",
        "ok": "success",
        "passed": "success",
        "1": "success",
    })

    data = data.dropna(subset=["timestamp", "ip_address"])
    data = data[data["ip_address"] != ""]
    data = data[data["status"].isin(["success", "failed"])]

    if data.empty:
        raise ValueError("No valid rows remain. Check timestamps and status values (success/failed).")

    return data.sort_values("timestamp").reset_index(drop=True)


def analyze_logs(
    logs: pd.DataFrame,
    threshold: int = 5,
    window_minutes: int = 10,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Detect bursts of failed logins from a single source IP.

    A potential alert is raised when `threshold` failed events occur within
    any rolling `window_minutes` interval for the same IP address.
    """
    enriched = logs.copy().sort_values("timestamp").reset_index(drop=True)
    enriched["event_type"] = enriched["status"].map({
        "success": "Successful login",
        "failed": "Failed login",
    })

    window = pd.Timedelta(minutes=int(window_minutes))
    alert_rows = []

    failures = enriched[enriched["status"] == "failed"]

    for ip, group in failures.groupby("ip_address"):
        group = group.sort_values("timestamp").reset_index(drop=True)
        times = group["timestamp"].tolist()

        # Sliding-window scan: for each event, count failures in the preceding window.
        left = 0
        best_count = 0
        best_start = None
        best_end = None

        for right, current_time in enumerate(times):
            while current_time - times[left] > window:
                left += 1
            count = right - left + 1
            if count > best_count:
                best_count = count
                best_start = times[left]
                best_end = current_time

        if best_count >= int(threshold):
            usernames = sorted(group["username"].dropna().astype(str).unique().tolist())
            alert_rows.append({
                "severity": "HIGH" if best_count >= threshold * 2 else "MEDIUM",
                "ip_address": ip,
                "failed_attempts_in_window": best_count,
                "threshold": int(threshold),
                "window_minutes": int(window_minutes),
                "first_seen": best_start,
                "last_seen": best_end,
                "targeted_usernames": ", ".join(usernames[:8]),
                "recommended_action": "Review source and authentication history; verify whether activity is legitimate.",
            })

    alerts = pd.DataFrame(alert_rows)
    if not alerts.empty:
        alerts = alerts.sort_values(
            ["failed_attempts_in_window", "ip_address"], ascending=[False, True]
        ).reset_index(drop=True)

    return alerts, enriched
