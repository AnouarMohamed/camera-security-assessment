#!/usr/bin/env python3
"""Collect non-authenticated HTTP, ONVIF, and RTSP responses from discovered hosts."""

import concurrent.futures
import http.client
import json
import socket
import ssl
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw"
HTTP_DIR = RAW / "http"
RTSP_DIR = RAW / "rtsp"
HTTP_DIR.mkdir(parents=True, exist_ok=True)
RTSP_DIR.mkdir(parents=True, exist_ok=True)

CAMERA_HOSTS = ["172.16.0.55", "172.16.2.0", "172.16.2.49", "172.16.2.199", "172.16.3.44"]
HIKVISION_HOSTS = ["172.16.0.55", "172.16.3.44"]
DAHUA_HOSTS = ["172.16.2.0", "172.16.2.199"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(
    NoRedirect(),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
)


def safe_name(value):
    return "".join(character if character.isalnum() else "-" for character in value).strip("-")


def fetch(label, url, soap_action=None):
    body = None
    headers = {"User-Agent": "camera-assessment/1.0"}
    if soap_action:
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            f'<s:Body><{soap_action} xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body>'
            '</s:Envelope>'
        ).encode("utf-8")
        headers["Content-Type"] = "application/soap+xml; charset=utf-8"
    request = urllib.request.Request(url, data=body, headers=headers)
    result = {"label": label, "url": url, "method": "POST" if body else "GET"}
    response = None
    try:
        response = OPENER.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
        return result

    result["status"] = response.status
    result["reason"] = response.reason
    result["headers"] = dict(response.headers.items())
    filename = safe_name(label)
    content = response.read(2 * 1024 * 1024)
    body_path = HTTP_DIR / f"{filename}.body"
    body_path.write_bytes(content)
    result["body_file"] = str(body_path.relative_to(ROOT))
    result["body_bytes"] = len(content)
    response.close()
    return result


def rtsp_request(ip, method):
    request = (
        f"{method} rtsp://{ip}:554/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: camera-assessment/1.0\r\n"
    )
    if method == "DESCRIBE":
        request += "Accept: application/sdp\r\n"
    request += "\r\n"
    result = {"ip": ip, "method": method, "request": request}
    try:
        with socket.create_connection((ip, 554), timeout=8) as sock:
            sock.settimeout(3)
            sock.sendall(request.encode("ascii"))
            chunks = []
            while sum(map(len, chunks)) < 65536:
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\r\n\r\n" in b"".join(chunks) and method == "OPTIONS":
                    break
        response = b"".join(chunks)
        result["response"] = response.decode("utf-8", errors="replace")
        path = RTSP_DIR / f"{ip}-{method.lower()}.txt"
        path.write_bytes(response)
        result["response_file"] = str(path.relative_to(ROOT))
        if response:
            result["status_line"] = result["response"].splitlines()[0]
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
    return result


def main():
    jobs = []
    for ip in CAMERA_HOSTS:
        jobs.append((f"{ip}-http-root", f"http://{ip}/", None))
        jobs.append((f"{ip}-https-root", f"https://{ip}/", None))
        jobs.append((f"{ip}-onvif-device-info", f"http://{ip}/onvif/device_service", "GetDeviceInformation"))
    for ip in HIKVISION_HOSTS:
        jobs.append((f"{ip}-hikvision-device-info", f"http://{ip}/ISAPI/System/deviceInfo", None))
    for ip in DAHUA_HOSTS:
        jobs.append((f"{ip}-dahua-system-info", f"http://{ip}/cgi-bin/magicBox.cgi?action=getSystemInfo", None))
    jobs.append(("172.16.0.51-port-8000-http", "http://172.16.0.51:8000/", None))

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        http_results = list(executor.map(lambda job: fetch(*job), jobs))
        rtsp_jobs = [(ip, method) for ip in CAMERA_HOSTS for method in ("OPTIONS", "DESCRIBE")]
        rtsp_results = list(executor.map(lambda job: rtsp_request(*job), rtsp_jobs))

    (RAW / "http-probes.json").write_text(json.dumps(http_results, indent=2) + "\n", encoding="utf-8")
    (RAW / "rtsp-probes.json").write_text(json.dumps(rtsp_results, indent=2) + "\n", encoding="utf-8")

    for result in http_results:
        print(result["label"], result.get("status", result.get("error")))
    for result in rtsp_results:
        print(result["ip"], result["method"], result.get("status_line", result.get("error")))


if __name__ == "__main__":
    main()
