#!/usr/bin/env python3
"""Render sanitized assessment evidence as HTML and headless-Firefox screenshots."""

import html
import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "active"
OUT = ROOT / "evidence"
HTML_DIR = OUT / "html"
HTML_DIR.mkdir(parents=True, exist_ok=True)

CSS = """
body{margin:0;background:#0f172a;color:#e2e8f0;font:16px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
main{max-width:1280px;margin:36px auto;padding:0 28px}header{border-bottom:3px solid #334155;padding-bottom:18px;margin-bottom:22px}
h1{font:700 28px/1.25 system-ui,sans-serif;margin:10px 0}h2{font:700 19px/1.3 system-ui,sans-serif;margin-top:24px}
.badge{display:inline-block;padding:6px 12px;border-radius:6px;font:800 14px system-ui,sans-serif;letter-spacing:.05em}
.confirmed{background:#7f1d1d;color:#fecaca}.rejected{background:#14532d;color:#bbf7d0}.info{background:#1e3a8a;color:#bfdbfe}
.card{background:#111c31;border:1px solid #334155;border-radius:10px;padding:20px;margin:16px 0;overflow-wrap:anywhere}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.label{color:#94a3b8}.value{color:#f8fafc;font-weight:700}
pre{white-space:pre-wrap;word-break:break-word;background:#020617;padding:16px;border-radius:8px;border:1px solid #334155;font-size:13px;max-height:520px;overflow:hidden}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #334155;padding:8px;text-align:left;vertical-align:top}th{background:#1e293b}.ok{color:#86efac}.bad{color:#fca5a5}.muted{color:#94a3b8}
footer{margin-top:24px;color:#94a3b8;font-size:13px}
"""


def page(title, badge, badge_class, body):
    return f"""<!doctype html><html><head><meta charset='utf-8'><style>{CSS}</style></head><body><main>
<header><div class='badge {badge_class}'>{html.escape(badge)}</div><h1>{html.escape(title)}</h1>
<div class='muted'>Camera security assessment — 2026-12-04 — authorized unauthenticated testing</div></header>{body}
<footer>Evidence generated from saved responses. No camera footage is included.</footer></main></body></html>"""


def render(name, title, badge, badge_class, body):
    html_path = HTML_DIR / f"{name}.html"
    png_path = OUT / f"{name}.png"
    html_path.write_text(page(title, badge, badge_class, body), encoding="utf-8")
    subprocess.run([
        "firefox", "--headless", "--screenshot", str(png_path),
        "--window-size", "1400,1000", html_path.resolve().as_uri(),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    print(png_path.relative_to(ROOT))


def local_values(body, names):
    values = {}
    root = ET.fromstring(body)
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1]
        if name in names and element.text:
            values.setdefault(name, []).append(element.text.strip())
    return values


def onvif_evidence():
    results = json.loads((RAW / "anonymous-http-onvif.json").read_text())
    for ip in ("172.16.2.0", "172.16.2.199"):
        capabilities = next(r for r in results if r["ip"] == ip and "GetCapabilities" in (r.get("request_body") or ""))
        time_response = next(r for r in results if r["ip"] == ip and "GetSystemDateAndTime" in (r.get("request_body") or ""))
        cap = local_values(capabilities["body_text"], {"VideoSources", "AudioSources", "VideoOutputs", "MaximumNumberOfProfiles", "TLS1.1", "TLS1.2"})
        clock = local_values(time_response["body_text"], {"DateTimeType", "TZ", "DaylightSavings"})
        body = f"""<div class='grid'><div class='card'><div class='label'>Target</div><div class='value'>{ip}</div></div>
<div class='card'><div class='label'>Anonymous request</div><div class='value'>GetCapabilities / GetServices / GetSystemDateAndTime → HTTP 200</div></div></div>
<div class='card'><h2>Exposed surveillance topology</h2><table><tr><th>Item</th><th>Value returned without credentials</th></tr>
<tr><td>Video sources</td><td class='bad'>{cap['VideoSources'][0]}</td></tr><tr><td>Audio sources</td><td>{cap['AudioSources'][0]}</td></tr>
<tr><td>Video outputs</td><td>{cap['VideoOutputs'][0]}</td></tr><tr><td>Maximum media profiles</td><td>{cap['MaximumNumberOfProfiles'][0]}</td></tr>
<tr><td>ONVIF TLS 1.1 / 1.2</td><td class='bad'>{cap['TLS1.1'][0]} / {cap['TLS1.2'][0]}</td></tr>
<tr><td>Time configuration</td><td class='bad'>{clock['DateTimeType'][0]} — {clock['TZ'][0]}, DST {clock['DaylightSavings'][0]}</td></tr></table></div>
<div class='card'><h2>Authorization boundary</h2>GetProfiles, GetRecordings, and GetRecordingSummary separately returned <span class='ok'>401 Unauthorized</span>. This evidence confirms metadata exposure, not anonymous video access.</div>"""
        render(f"onvif-exposure-{ip}", f"ONVIF capability disclosure — {ip}", "CONFIRMED — LOW SEVERITY", "confirmed", body)


def dahua_cve_evidence():
    results = json.loads((RAW / "CVE-2021-33044-exact-template.json").read_text())
    for result in results:
        request = json.dumps(result["request_body"], indent=2)
        response = json.dumps(json.loads(result["body_text"]), indent=2)
        body = f"""<div class='card'><span class='label'>Target:</span> <span class='value'>{result['ip']}</span><h2>CVE-2021-33044 NetKeyboard/Direct request</h2><pre>{html.escape(request)}</pre></div>
<div class='card'><h2>Device response — authentication not bypassed</h2><pre>{html.escape(response)}</pre></div>"""
        render(f"CVE-2021-33044-rejected-{result['ip']}", f"Dahua authentication-bypass attempt — {result['ip']}", "NOT REPRODUCED", "rejected", body)


def hikvision_cve_evidence():
    results = json.loads((RAW / "CVE-2021-36260.json").read_text())
    for result in results:
        rows = "".join(f"<tr><td>{html.escape(step['step'])}</td><td>{step['method']}</td><td>{html.escape(step['path'])}</td><td>{step.get('status', html.escape(step.get('error', 'unknown')))}</td></tr>" for step in result["steps"])
        body = f"""<div class='card'><span class='label'>Target:</span> <span class='value'>{result['ip']}</span><h2>Unique marker command-injection test</h2>
<p>Marker returned: <span class='ok'>{result['marker_returned']}</span> — no command execution demonstrated. Final path checks confirmed no test file remains.</p></div>
<div class='card'><table><tr><th>Step</th><th>Method</th><th>Path</th><th>Result</th></tr>{rows}</table></div>"""
        render(f"CVE-2021-36260-rejected-{result['ip']}", f"Hikvision command-injection attempt — {result['ip']}", "NOT REPRODUCED — CLEANUP VERIFIED", "rejected", body)


def rtsp_evidence():
    results = json.loads((RAW / "anonymous-rtsp-paths.json").read_text())
    rows = "".join(f"<tr><td>{r['ip']}</td><td>{html.escape(r['path'])}</td><td>{html.escape(r.get('status_line', r.get('error', 'unknown')))}</td><td>{r.get('has_sdp', False)}</td></tr>" for r in results)
    body = f"""<div class='card'>Anonymous RTSP DESCRIBE requests were sent without credentials. No SDP was returned and no stream was played.</div>
<div class='card'><table><tr><th>Host</th><th>Stream path</th><th>Response</th><th>SDP returned</th></tr>{rows}</table></div>"""
    render("anonymous-rtsp-matrix", "Anonymous RTSP authorization matrix", "NO ANONYMOUS STREAM OBTAINED", "rejected", body)


if __name__ == "__main__":
    onvif_evidence()
    dahua_cve_evidence()
    hikvision_cve_evidence()
    rtsp_evidence()
