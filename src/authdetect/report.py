"""Output writers: JSON, CSV, Markdown and a self-contained HTML incident report."""
from __future__ import annotations

import base64
import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__, mitre
from .models import SEVERITY_ORDER, Alert, AuthEvent


def summarize(alerts: list[Alert], events: list[AuthEvent]) -> dict[str, Any]:
    severities = Counter(a.severity for a in alerts)
    techniques = Counter(t for a in alerts for t in a.mitre)
    attackers = Counter()
    for alert in alerts:
        for ip in {e.src_ip for e in alert.events if e.src_ip}:
            attackers[ip] += 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool_version": __version__,
        "events_analyzed": len(events),
        "events_by_source": dict(Counter(e.source for e in events)),
        "time_range": {
            "start": min(e.timestamp for e in events).isoformat() if events else None,
            "end": max(e.timestamp for e in events).isoformat() if events else None,
        },
        "alert_count": len(alerts),
        "alerts_by_severity": {s: severities.get(s, 0) for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)},
        "mitre_techniques": [
            {"id": t, "name": mitre.TECHNIQUES.get(t, {}).get("name", ""), "tactic": mitre.TECHNIQUES.get(t, {}).get("tactic", ""), "alerts": n}
            for t, n in techniques.most_common()
        ],
        "top_source_ips": [{"ip": ip, "alerts": n} for ip, n in attackers.most_common(10)],
        "event_categories": [
            {"source": src, "action": act, "events": n}
            for (src, act), n in sorted(Counter((e.source, e.action) for e in events).items(), key=lambda kv: (kv[0][0], -kv[1]))
        ],
    }


def write_json(path: Path, alerts: list[Alert], events: list[AuthEvent]) -> None:
    payload = {"summary": summarize(alerts, events), "alerts": [a.to_dict() for a in alerts]}
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def write_csv(path: Path, alerts: list[Alert]) -> None:
    columns = ["alert_id", "severity", "rule_id", "title", "first_seen", "last_seen", "event_count", "users", "src_ips", "hosts", "mitre"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for alert in alerts:
            row = alert.to_dict(include_events=False)
            writer.writerow({
                **{c: row[c] for c in columns if c not in ("users", "src_ips", "hosts", "mitre")},
                "users": ";".join(row["users"]),
                "src_ips": ";".join(row["src_ips"]),
                "hosts": ";".join(row["hosts"]),
                "mitre": ";".join(row["mitre"]),
            })


def write_markdown(path: Path, alerts: list[Alert], events: list[AuthEvent]) -> None:
    s = summarize(alerts, events)
    lines = [
        "# Authentication Threat Detection Report",
        "",
        f"Generated {s['generated_at']} by auth-log-attack-detector v{s['tool_version']}.",
        "",
        f"- Events analyzed: **{s['events_analyzed']}** ({', '.join(f'{k}: {v}' for k, v in s['events_by_source'].items())})",
        f"- Time range (UTC): {s['time_range']['start']} to {s['time_range']['end']}",
        f"- Alerts: **{s['alert_count']}** ("
        + ", ".join(f"{k}: {v}" for k, v in s["alerts_by_severity"].items() if v)
        + ")",
        "",
        "## Alerts",
        "",
        "| Severity | Rule | Title | First seen (UTC) | Events | Source IPs | Users | ATT&CK |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for a in alerts:
        d = a.to_dict(include_events=False)
        lines.append(
            f"| {a.severity.upper()} | {a.rule_id} | {a.title} | {a.first_seen:%Y-%m-%d %H:%M:%S} | {a.count} | "
            f"{', '.join(d['src_ips']) or '-'} | {', '.join(d['users'][:5]) + (' ...' if len(d['users']) > 5 else '') or '-'} | {', '.join(a.mitre)} |"
        )
    lines += ["", "## MITRE ATT&CK coverage", "", "| Technique | Name | Tactic | Alerts |", "|---|---|---|---|"]
    for t in s["mitre_techniques"]:
        lines.append(f"| [{t['id']}]({mitre.url(t['id'])}) | {t['name']} | {t['tactic']} | {t['alerts']} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def timeline_png(alerts: list[Alert], events: list[AuthEvent]) -> bytes | None:
    """Render failed/successful logins over time with alert markers. Returns PNG bytes,
    or None when matplotlib is not installed."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.dates as mdates
        import matplotlib.pyplot as plt
    except ImportError:
        return None
    if not events:
        return None

    from datetime import timedelta

    bucket = timedelta(minutes=10)
    start = min(e.timestamp for e in events).replace(minute=0, second=0, microsecond=0)
    failures: Counter = Counter()
    successes: Counter = Counter()
    for e in events:
        slot = start + ((e.timestamp - start) // bucket) * bucket
        if e.action == "login_failure":
            failures[slot] += 1
        elif e.action == "login_success":
            successes[slot] += 1
    slots = sorted(set(failures) | set(successes))

    fig, ax = plt.subplots(figsize=(11, 3.6), dpi=110)
    ax.bar(slots, [failures[s] for s in slots], width=bucket * 0.9, color="#d1495b", label="Failed logins", align="edge")
    ax.bar(slots, [successes[s] for s in slots], width=bucket * 0.9, bottom=[failures[s] for s in slots], color="#2e86ab", label="Successful logins", align="edge")
    colors = {"critical": "#6a040f", "high": "#e85d04", "medium": "#f4a261", "low": "#8d99ae", "informational": "#adb5bd"}
    ymax = max([failures[s] + successes[s] for s in slots] or [1])
    seen = set()
    for a in alerts:
        label = a.severity if a.severity not in seen else None
        seen.add(a.severity)
        ax.axvline(a.first_seen, color=colors[a.severity], linestyle="--", linewidth=1, alpha=0.9, label=f"{label} alert" if label else None)
    ax.set_ylim(0, ymax * 1.15)
    ax.set_ylabel("Events per 10 min")
    ax.set_title("Authentication activity and alerts (UTC)")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d %H:%M"))
    ax.legend(loc="upper left", fontsize=8, ncol=3, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.autofmt_xdate()
    fig.tight_layout()
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png")
    plt.close(fig)
    return buffer.getvalue()


def write_html(path: Path, alerts: list[Alert], events: list[AuthEvent], chart_path: Path | None = None) -> None:
    env = Environment(loader=PackageLoader("authdetect", "templates"), autoescape=select_autoescape(["html", "j2"]))
    template = env.get_template("report.html.j2")
    png = timeline_png(alerts, events)
    if png and chart_path:
        chart_path.write_bytes(png)
    html = template.render(
        summary=summarize(alerts, events),
        alerts=[a.to_dict() for a in alerts],
        mitre_url=mitre.url,
        chart=base64.b64encode(png).decode() if png else None,
    )
    path.write_text(html, encoding="utf-8")
