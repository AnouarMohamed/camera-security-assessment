# Camera Security Briefing

**Date:** 2026-12-04  
**Network assessed:** `172.16.0.0/22` from `172.16.3.49` (`wlp1s0`)  
**Coverage:** 1,024 addresses checked; 297 hosts responded; camera-related TCP services checked on all responding hosts.

## Executive summary

Five Hikvision/Dahua video-surveillance endpoints were identified, plus one unresolved service on another host:

| Address | Identification | Role | Exposure |
|---|---|---|---|
| `172.16.2.0` | Dahua `DH-XVR5232AN-4KL-I3` | Confirmed XVR | HTTP, HTTPS, RTSP, Dahua protocol `37777` |
| `172.16.2.199` | Dahua `DH-XVR5232AN-4KL-I3` | Confirmed XVR | HTTP, HTTPS, RTSP, Dahua protocol `37777` |
| `172.16.3.44` | Hikvision `DS-8632NXI-K8` | Confirmed NVR | HTTP, HTTPS, RTSP, Hikvision control `8000`, TLS control `8443` |
| `172.16.0.55` | Hikvision; exact model not exposed | Confirmed Hikvision video appliance | HTTP, HTTPS, RTSP, Hikvision control `8000`, TLS control `8443` |
| `172.16.2.49` | Hikvision-associated TLS certificate; model/role unresolved | Camera-like device | HTTPS/nginx `443`, RTSP `554` |
| `172.16.0.51` | Unknown | Unresolved; not counted as a video endpoint | TCP `8000` only |

No individual camera model was conclusively identified. Cameras may be connected behind the recorders' private/PoE interfaces or located on other VLANs.

## Priority findings

1. **Medium — surveillance services are reachable from a general user network.** The assessment host reached management, streaming, discovery, and vendor-control services on the same `/22` containing ordinary user devices. Review VLAN and ACL isolation first.
2. **Medium — cleartext-capable services and legacy Digest-MD5 authentication are exposed.** HTTP returned login content without redirecting to HTTPS on the four fingerprinted recorders. RTSP and vendor-control ports increase the attack surface. Digest authentication was observed, but it does not replace transport encryption.
3. **Medium — HTTPS certificate identity is not deployable as currently configured.** Certificates are self-signed/device-issued and do not match current IP addresses. Dahua certificates contain other IP addresses; Hikvision certificates contain a hash or `127.0.0.1` rather than the current address.
4. **Medium — recorder clocks are incorrect.** `172.16.0.55` was approximately **5 h 8 min** ahead; `172.16.2.0`, `172.16.2.199`, and `172.16.3.44` were approximately **1 hour** ahead. Recording and log timestamps may be unreliable.
5. **Low — unauthenticated metadata disclosure.** Dahua ONVIF responses disclose exact model and MAC address. Hikvision UPnP on `172.16.3.44` discloses model, serial number, and software components.

## Positive observations

- Dahua ONVIF device-information, system-information, and tested RTSP requests returned `401 Unauthorized`.
- Hikvision ISAPI device-information requests returned `401 Unauthorized` on `172.16.0.55` and `172.16.3.44`.
- The tested Hikvision RTSP channel `/Streaming/Channels/101` returned `401 Unauthorized` on those two hosts.
- Telnet and FTP were not open on the four fingerprinted recorders.
- These are endpoint-specific results, not proof that every stream, API, or account is secure.

## Authorized active-testing update

Active unauthenticated tests were performed after the operator reported system-administrator authorization. **No tested CVE exploit succeeded and no anonymous stream or recording access was obtained.** Dahua `CVE-2021-33044` and `CVE-2021-33045`, Hikvision `CVE-2017-7921`, and Hikvision `CVE-2021-36260` were not reproduced.

A new low-severity issue was confirmed: both Dahua XVRs expose ONVIF services, capabilities, video-source counts, and manual-time configuration without authentication. ONVIF media profiles, recording lists, and recording summaries still required authentication. See [`ACTIVE_TEST_RESULTS.md`](ACTIVE_TEST_RESULTS.md) for exact tests and limitations.

## Immediate actions

1. Place cameras/NVRs/XVRs in a dedicated surveillance VLAN; allow only approved VMS and administrator hosts to reach management and vendor-control ports.
2. Disable unused HTTP, UPnP/SSDP, ONVIF discovery, and vendor-control services; require encrypted management where supported.
3. Deploy internally trusted certificates with correct DNS/IP SANs and stop normalizing certificate-warning bypasses.
4. Configure a reliable NTP source, correct time zones, and monitor clock drift on every recorder and camera.
5. Retrieve exact firmware versions through the authorized administrative interface and compare them with current vendor security bulletins.
6. Audit accounts for unique strong passwords, removed defaults, least privilege, lockout, logging, and remote/P2P access.

## Directory guide

- [`ACTIVE_TEST_RESULTS.md`](ACTIVE_TEST_RESULTS.md) — authorized anonymous-stream, ONVIF, and CVE attempts.
- [`DEVICE_INVENTORY.md`](DEVICE_INVENTORY.md) — per-device identification, ports, authentication responses, certificates, and clock evidence.
- [`SECURITY_NOTES.md`](SECURITY_NOTES.md) — confirmed findings, impact, evidence, and remediation.
- [`POSSIBLE_WEAKNESSES.md`](POSSIBLE_WEAKNESSES.md) — unverified risks and the next tests to perform.
- [`REMEDIATION_PLAN.md`](REMEDIATION_PLAN.md) — prioritized corrective actions and acceptance tests.
- [`METHODOLOGY.md`](METHODOLOGY.md) — scope, commands, and limitations.
- [`evidence/`](evidence/README.md) — labeled screenshots generated from saved responses, without camera footage.
- [`inventory.csv`](inventory.csv) — machine-readable device inventory.
- [`findings.csv`](findings.csv) — machine-readable findings register.
- `raw/` — Nmap outputs, ONVIF/SSDP responses, HTTP/RTSP evidence, TLS output, and clock measurements.
- `scripts/` — reproducible discovery, active-check, and evidence-generation scripts.

Authorized testing included controlled CVE attempts and a delayed Hydra credential assessment. No denial-of-service testing, persistence, firmware modification, configuration changes, or video recording was performed. Valid credentials and sensitive brute-force logs are excluded from Git.
