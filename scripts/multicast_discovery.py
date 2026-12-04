#!/usr/bin/env python3
"""Discover ONVIF and UPnP/SSDP devices without authentication."""

import argparse
import json
import socket
import struct
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

ONVIF_GROUP = "239.255.255.250"
ONVIF_PORT = 3702
SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900


def receive_until(sock, seconds, limit=512):
    responses = []
    deadline = time.monotonic() + seconds
    while len(responses) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            payload, address = sock.recvfrom(65535)
        except socket.timeout:
            break
        except OSError:
            continue
        responses.append({
            "source_ip": address[0],
            "source_port": address[1],
            "text": payload.decode("utf-8", errors="replace"),
        })
    return responses


def onvif_probe(local_ip, listen_seconds):
    message_id = f"urn:uuid:{uuid.uuid4()}"
    probe = f"""<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
 <e:Header>
  <w:MessageID>{message_id}</w:MessageID>
  <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
  <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
 </e:Header>
 <e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>
</e:Envelope>""".encode("utf-8")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
    membership = socket.inet_aton(ONVIF_GROUP) + socket.inet_aton(local_ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
    sock.sendto(probe, (ONVIF_GROUP, ONVIF_PORT))
    responses = receive_until(sock, listen_seconds)
    sock.close()

    parsed = []
    for response in responses:
        item = {k: v for k, v in response.items() if k != "text"}
        try:
            root = ET.fromstring(response["text"])
            values = {}
            for element in root.iter():
                tag = element.tag.rsplit("}", 1)[-1]
                if tag in {"Types", "Scopes", "XAddrs", "MetadataVersion", "Address"} and element.text:
                    values.setdefault(tag, []).append(element.text.strip())
            item["parsed"] = values
        except ET.ParseError:
            item["parse_error"] = "Response was not well-formed XML"
        parsed.append(item)

    return {
        "method": "ONVIF WS-Discovery Probe for NetworkVideoTransmitter",
        "destination": f"{ONVIF_GROUP}:{ONVIF_PORT}/udp",
        "message_id": message_id,
        "response_count": len(responses),
        "devices": parsed,
        "raw_responses": responses,
    }


def ssdp_probe(local_ip, listen_seconds):
    request = "\r\n".join([
        "M-SEARCH * HTTP/1.1",
        f"HOST: {SSDP_GROUP}:{SSDP_PORT}",
        'MAN: "ssdp:discover"',
        "MX: 3",
        "ST: ssdp:all",
        "USER-AGENT: camera-assessment/1.0",
        "",
        "",
    ]).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
    sock.sendto(request, (SSDP_GROUP, SSDP_PORT))
    responses = receive_until(sock, listen_seconds)
    sock.close()

    parsed = []
    for response in responses:
        lines = response["text"].replace("\r\n", "\n").split("\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().upper()] = value.strip()
        parsed.append({
            "source_ip": response["source_ip"],
            "source_port": response["source_port"],
            "status_line": lines[0] if lines else "",
            "headers": headers,
        })

    return {
        "method": "SSDP M-SEARCH for ssdp:all",
        "destination": f"{SSDP_GROUP}:{SSDP_PORT}/udp",
        "response_count": len(responses),
        "devices": parsed,
        "raw_responses": responses,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local-ip", required=True, help="IPv4 address of the assessment interface")
    parser.add_argument("--seconds", type=float, default=8, help="Listening time per protocol")
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    results = {
        "onvif-discovery.json": onvif_probe(args.local_ip, args.seconds),
        "ssdp-discovery.json": ssdp_probe(args.local_ip, args.seconds),
    }
    for filename, result in results.items():
        path = args.output_dir / filename
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"{filename}: {result['response_count']} response(s)")


if __name__ == "__main__":
    main()
