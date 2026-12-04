#!/usr/bin/env python3
"""Active but non-destructive anonymous RTSP, ONVIF, and version checks."""

import concurrent.futures
import json
import socket
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "raw" / "active"
OUT.mkdir(parents=True, exist_ok=True)
SSL_CONTEXT = ssl._create_unverified_context()

DAHUA = ["172.16.2.0", "172.16.2.199"]
HIKVISION = ["172.16.0.55", "172.16.2.49", "172.16.3.44"]


def safe(value):
    return "".join(c if c.isalnum() else "-" for c in value).strip("-")


def http_check(ip, path, method="GET", body=None, namespace=None):
    url = f"http://{ip}{path}"
    data = body.encode("utf-8") if body is not None else None
    headers = {"User-Agent": "authorized-camera-assessment/1.0"}
    if body is not None:
        headers["Content-Type"] = "application/soap+xml; charset=utf-8" if namespace else "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    result = {"ip": ip, "url": url, "method": method, "request_body": body}
    response = None
    try:
        response = urllib.request.urlopen(request, timeout=10, context=SSL_CONTEXT)
    except urllib.error.HTTPError as error:
        response = error
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
        return result
    content = response.read(512 * 1024)
    result["status"] = response.status
    result["headers"] = dict(response.headers.items())
    result["body_text"] = content.decode("utf-8", errors="replace")
    result["body_bytes"] = len(content)
    response.close()
    return result


def rtsp_check(ip, path):
    url = f"rtsp://{ip}:554{path}"
    request = (
        f"DESCRIBE {url} RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: authorized-camera-assessment/1.0\r\n"
        "Accept: application/sdp\r\n\r\n"
    )
    result = {"ip": ip, "path": path, "url": url, "method": "DESCRIBE"}
    try:
        with socket.create_connection((ip, 554), timeout=8) as sock:
            sock.settimeout(4)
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
        response = b"".join(chunks)
        result["response"] = response.decode("utf-8", errors="replace")
        if response:
            result["status_line"] = result["response"].splitlines()[0]
            result["has_sdp"] = b"m=video" in response or b"Content-Type: application/sdp" in response
        else:
            result["error"] = "Empty response"
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
    return result


def soap_body(action, namespace, inner=""):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        f'<s:Body><{action} xmlns="{namespace}">{inner}</{action}></s:Body>'
        '</s:Envelope>'
    )


def main():
    http_jobs = []
    for ip in DAHUA:
        for action in ("getSoftwareVersion", "getDeviceType", "getHardwareVersion", "getSerialNo"):
            http_jobs.append((ip, f"/cgi-bin/magicBox.cgi?action={action}", "GET", None, None))
        http_jobs.append((ip, "/onvif/device_service", "POST", soap_body(
            "GetSystemDateAndTime", "http://www.onvif.org/ver10/device/wsdl"), "device"))
        http_jobs.append((ip, "/onvif/device_service", "POST", soap_body(
            "GetServices", "http://www.onvif.org/ver10/device/wsdl"), "device"))
        http_jobs.append((ip, "/onvif/device_service", "POST", soap_body(
            "GetCapabilities", "http://www.onvif.org/ver10/device/wsdl",
            '<Category xmlns="http://www.onvif.org/ver10/schema">All</Category>'), "device"))
    for ip in HIKVISION:
        for path in ("/ISAPI/System/capabilities", "/ISAPI/System/time", "/SDK/webLanguage"):
            http_jobs.append((ip, path, "GET", None, None))

    rtsp_jobs = []
    for ip in DAHUA:
        for channel in (1, 2):
            for subtype in (0, 1):
                rtsp_jobs.append((ip, f"/cam/realmonitor?channel={channel}&subtype={subtype}"))
    for ip in HIKVISION:
        for path in ("/Streaming/Channels/101", "/Streaming/Channels/102", "/Streaming/Channels/201", "/Streaming/Channels/202"):
            rtsp_jobs.append((ip, path))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        http_results = list(executor.map(lambda job: http_check(*job), http_jobs))
        rtsp_results = list(executor.map(lambda job: rtsp_check(*job), rtsp_jobs))

    (OUT / "anonymous-http-onvif.json").write_text(json.dumps(http_results, indent=2) + "\n", encoding="utf-8")
    (OUT / "anonymous-rtsp-paths.json").write_text(json.dumps(rtsp_results, indent=2) + "\n", encoding="utf-8")

    for result in http_results:
        print(result["ip"], result["url"].split(result["ip"], 1)[1], result.get("status", result.get("error")))
    for result in rtsp_results:
        print(result["url"], result.get("status_line", result.get("error")), "SDP=" + str(result.get("has_sdp", False)))


if __name__ == "__main__":
    main()
