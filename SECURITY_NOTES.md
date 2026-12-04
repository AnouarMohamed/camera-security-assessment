# Security Notes

This file separates observed issues from unverified possibilities. Ratings reflect exposure and operational impact in the tested context; they are not CVSS scores.

## CAM-01 — Surveillance management exposed to a general network

**Severity:** Medium  
**Status:** Confirmed exposure; network-policy intent requires confirmation  
**Affected:** all identified surveillance endpoints

The assessment host on `172.16.3.49/22` reached camera/NVR web, RTSP, ONVIF/UPnP discovery, and vendor-control services. The same `/22` contained numerous ordinary user devices. This provides a broad lateral path to sensitive video systems and increases the effect of any compromised user endpoint.

**Remediation**

- Move cameras, NVRs, and XVRs to a dedicated surveillance VLAN/VRF.
- Permit only authorized VMS and administrator addresses to management ports.
- Limit user access to only the specific viewing proxy/application required.
- Restrict east-west traffic and log denied and accepted administration attempts.
- Do not expose `8000`, `37777`, ONVIF, or RTSP broadly merely because viewing is required.

## CAM-02 — Cleartext-capable services and legacy Digest-MD5 authentication

**Severity:** Medium  
**Status:** Confirmed  
**Affected:** `172.16.0.55`, `172.16.2.0`, `172.16.2.199`, `172.16.3.44`; RTSP also exposed on `172.16.2.49`

HTTP on port `80` returned web content rather than redirecting to HTTPS on the four fingerprinted recorders. Dahua HTTP/ONVIF and Hikvision ISAPI challenges used Digest with MD5. RTSP on `554` and Dahua/Hikvision control protocols on `37777`/`8000` were also reachable.

Digest authentication avoids sending a password directly as Basic authentication would, but it is not transport encryption. Cleartext HTTP can expose session material and content, captured Digest exchanges can enable offline password attacks, and RTSP/video confidentiality depends on configuration.

**Remediation**

- Disable HTTP where operationally possible or enforce an immediate HTTPS redirect before any login content.
- Prefer HTTPS and encrypted vendor-control services such as the Hikvision TLS endpoint on `8443`.
- Use RTSPS or a protected VMS/VPN path where supported; otherwise confine RTSP to the surveillance VLAN.
- Use strong, unique passwords to reduce offline-attack risk.
- Verify session cookies/tokens are only used over TLS and carry appropriate security attributes.

## CAM-03 — Invalid or mismatched HTTPS certificate identities

**Severity:** Medium  
**Status:** Confirmed  
**Affected:** all five identified video endpoints

- `172.16.2.0` presents a certificate for `172.16.3.31`.
- `172.16.2.199` presents a certificate for `172.16.2.173`.
- `172.16.0.55` and `172.16.3.44` present self-signed certificates whose hash-like common names do not identify their current addresses.
- `172.16.2.49` presents a self-signed Hikvision certificate for `127.0.0.1`.

Administrators must bypass validation or trust unsuitable device certificates. This weakens protection against interception and makes certificate warnings routine.

**Remediation**

- Assign stable DNS names and issue certificates from the organization's internal CA with correct SANs.
- Trust that CA only on authorized management/VMS systems.
- Replace certificates after address changes and document renewal ownership.
- Avoid distributing or trusting the current self-signed certificates as a permanent solution.

## CAM-04 — Incorrect recorder clocks

**Severity:** Medium  
**Status:** Confirmed  
**Affected:** `172.16.0.55`, `172.16.2.0`, `172.16.2.199`, `172.16.3.44`

HTTP `Date` headers were compared with the assessment host's UTC time at each request midpoint:

| Host | Observed skew |
|---|---:|
| `172.16.0.55` | `+18,483 s` — about 5 h 8 min ahead |
| `172.16.2.0` | `+3,644 s` — about 1 h 1 min ahead |
| `172.16.2.199` | `+3,633 s` — about 1 h 1 min ahead |
| `172.16.3.44` | `+3,600 s` — 1 hour ahead |

Incorrect timestamps weaken investigations, evidence integrity, alert correlation, TLS troubleshooting, and incident timelines. The cause may be NTP, time-zone, or manual-clock misconfiguration.

**Remediation**

- Configure the same authenticated/reliable organizational NTP source on all devices.
- Correct both UTC offset and time-zone/DST settings.
- Verify camera clocks as well as recorder clocks.
- Alert on excessive drift and document any timestamp correction needed for existing recordings.

## CAM-05 — Unauthenticated device metadata disclosure

**Severity:** Low  
**Status:** Confirmed  
**Affected:** Dahua XVRs and `172.16.3.44`

Both Dahua XVRs responded to unauthenticated ONVIF discovery with exact model, MAC address, UUID, profiles, and service URL. Hikvision `172.16.3.44` exposed model, serial number, and software-component versions through UPnP/SSDP.

This information supports device inventory but also lets an attacker select model-specific attacks without credentials.

**Remediation**

- Restrict discovery multicast/broadcast traffic to the surveillance and VMS networks.
- Disable UPnP/SSDP if it is not required; ONVIF discovery should be reachable only by authorized VMS hosts where feasible.
- Keep firmware current because exact model/version exposure makes outdated devices easier to target.

## Security controls observed

- Tested Dahua system-information, ONVIF device-information, and RTSP resource requests required authentication.
- Tested Hikvision ISAPI and standard channel RTSP requests on `172.16.0.55` and `172.16.3.44` required authentication.
- Hikvision web responses included `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff`.
- Dahua responses included a Content Security Policy, HSTS, `X-Frame-Options`, and `X-Content-Type-Options`; the CSP still allows `unsafe-inline` and `unsafe-eval`.
- `172.16.2.49` negotiated TLS 1.3, although its certificate identity is invalid for the host.

These positive results do not replace an authenticated configuration and authorization review.

## CAM-06 — Unauthenticated ONVIF capability and topology disclosure

**Severity:** Low  
**Status:** Confirmed during authorized active testing  
**Affected:** `172.16.2.0`, `172.16.2.199`

Both Dahua XVRs returned `200 OK` without credentials for ONVIF `GetServices`, `GetCapabilities`, and `GetSystemDateAndTime`. Responses disclosed service URLs and versions, 23 video/audio sources on `172.16.2.0`, 28 on `172.16.2.199`, recording/search/replay capabilities, HTTP service addresses, and `TLS1.1=false` / `TLS1.2=false` in ONVIF security capabilities. They also confirmed `DateTimeType=Manual`.

Media profiles, recording lists, and recording summaries returned `401 Unauthorized`; this finding is not anonymous video access. The exposure aids reconnaissance, and cleartext ONVIF use can expose credentials and metadata to an appropriately positioned network attacker.

**Remediation**

- Restrict ONVIF to authorized VMS hosts on the surveillance VLAN.
- Disable unused ONVIF services and discovery.
- Use an encrypted VMS/VPN path where ONVIF TLS is unavailable.
- Replace manual time configuration with reliable NTP.

See `ACTIVE_TEST_RESULTS.md` and `raw/active/anonymous-http-onvif.json` for the complete evidence.
