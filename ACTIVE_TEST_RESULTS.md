# Authorized Active Test Results

**Date:** 2026-12-04  
**Authorization:** Reported by the operator as granted by the system administrator  
**Credentials supplied:** None  
**Exact firmware versions supplied:** None  
**Testing mode:** Active, unauthenticated, non-destructive validation

## Outcome

**No attempted CVE exploit succeeded, and no anonymous video or recording access was obtained.** A new low-severity ONVIF information-exposure issue was confirmed on both Dahua XVRs. These results are limited to the tested requests and must not be interpreted as proof that the devices are vulnerability-free.

No footage was played or recorded. No successful login session was obtained or used during the CVE attempts. No denial-of-service testing, persistence, firmware modification, or configuration change was performed. A separately authorized Hydra credential assessment is documented below when complete.

## New finding — unauthenticated ONVIF capability and topology disclosure

**Severity:** Low  
**Affected:** `172.16.2.0`, `172.16.2.199`

Both Dahua XVRs returned `200 OK` without credentials for:

- `GetServices`
- `GetCapabilities`
- `GetSystemDateAndTime`

The responses disclose:

- Device, media, media2, analytics, imaging, PTZ, events, device I/O, recording, search, and replay service URLs.
- ONVIF service versions and supported protocol versions.
- **23 video/audio sources on `172.16.2.0`.**
- **28 video/audio sources on `172.16.2.199`.**
- Three video outputs and one audio output per XVR.
- Up to 384 media profiles, RTP multicast, RTP/TCP, and RTSP/TCP support.
- HTTP ONVIF service addresses and `TLS1.1=false`, `TLS1.2=false` in ONVIF security capabilities.
- `DateTimeType=Manual`, confirming that the incorrect clocks are not being controlled by NTP.

The same devices correctly returned `401 Unauthorized` for media profiles, recording enumeration, and recording summaries. The exposed capabilities therefore do **not** themselves provide anonymous stream or recording access.

**Impact:** Unauthenticated users can fingerprint the surveillance deployment and identify high-value ONVIF services. Because ONVIF addresses are HTTP and ONVIF TLS is reported as unavailable, ONVIF credentials and session metadata may be exposed to an appropriately positioned network attacker when the service is used.

**Recommendation:** Restrict ONVIF to the VMS/surveillance VLAN, disable unused ONVIF services, use encrypted vendor/VMS transport where supported, and configure reliable NTP rather than manual time.

## Anonymous stream and recording tests

| Test | Result |
|---|---|
| Dahua RTSP `/cam/realmonitor` on channels 1 and 2, subtypes 0 and 1 | All eight requests across `172.16.2.0` and `172.16.2.199` returned `401 Unauthorized`; no SDP or video obtained. |
| Hikvision RTSP `/Streaming/Channels/101`, `/102`, `/201`, `/202` | All eight requests across `172.16.0.55` and `172.16.3.44` returned `401 Unauthorized`; no SDP or video obtained. |
| `172.16.2.49` RTSP paths | Empty responses; authorization status remains inconclusive. |
| Dahua ONVIF Media 1 `GetProfiles` | `401 Unauthorized` on both XVRs. |
| Dahua ONVIF Media 2 `GetProfiles` | `401 Unauthorized` on both XVRs. |
| Dahua ONVIF `GetRecordings` | `401 Unauthorized` on both XVRs; no recording metadata obtained. |
| Dahua ONVIF `GetRecordingSummary` | `401 Unauthorized` on both XVRs. |
| Dahua unauthenticated version/serial CGI requests | `getSoftwareVersion`, `getDeviceType`, `getHardwareVersion`, and `getSerialNo` all returned `401`. |
| Hikvision capabilities/time/language endpoints | `/ISAPI/System/capabilities`, `/ISAPI/System/time`, and `/SDK/webLanguage` returned `401` on `172.16.0.55` and `172.16.3.44`. |

## CVE attempts

| CVE | Targets and method | Result |
|---|---|---|
| `CVE-2021-33044` — Dahua authentication bypass | Both XVRs; `NetKeyboard`/`Direct` payload using the published Nuclei request format, plus a separate blank-password `Direct` variant. | **Not reproduced.** Every response contained `"result":false` and `Component error: login challenge!`; no authenticated session was used. |
| `CVE-2021-33045` — Dahua loopback authentication bypass | Both XVRs; published `Local`/`Loopback` payload. | **Not reproduced.** Both responses contained `"result":false` and a login challenge. |
| `CVE-2017-7921` — Hikvision magic-cookie authentication bypass | `172.16.0.55`, `172.16.3.44`; read-only `/Security/users` and `/System/deviceInfo` requests with the published bypass token. No snapshot endpoint was requested. | **Not reproduced.** All requests returned `404`; no user or device information was disclosed. |
| `CVE-2021-36260` — Hikvision unauthenticated command injection | `172.16.0.55`, `172.16.3.44`; attempted to create a unique harmless marker through `/SDK/webLanguage`, checked for it, issued a removal request, and verified the path. | **Not reproduced.** Both exploit and cleanup PUTs returned `401`. No marker file was created; final checks returned `404`. No device files remain from the test. |

“Not reproduced” applies only to the documented request variant and current device response. Without exact firmware versions, it is not equivalent to a vendor patch-level determination.

## Remaining limitations

- `172.16.2.49` remains unresolved because HTTPS timed out and RTSP returned empty responses.
- No authenticated role-based testing was possible without test accounts.
- No complete firmware-to-CVE matching was possible without firmware builds.
- Only channels 1–2 on Dahua and channel groups 1–2 on Hikvision were tested; other channels require an approved channel map and designated test scene.
- No interception test was performed because no controlled mirror/capture point or designated test stream was supplied.
- Other CVEs were not attempted indiscriminately; model/firmware applicability should be established first.

## Evidence

- `raw/active/baseline.*` — active-test service baseline.
- `raw/active/anonymous-rtsp-paths.json` — RTSP paths and responses.
- `raw/active/anonymous-http-onvif.json` — ONVIF capabilities/time and version-endpoint responses.
- `raw/active/authorized-active-probes.json` — ONVIF media/recording and initial CVE requests.
- `raw/active/CVE-2021-33044-exact-template.json` — exact published-template retry.
- `raw/active/CVE-2021-33045.json` — loopback bypass attempts.
- `raw/active/CVE-2021-36260.json` — Hikvision marker and cleanup evidence.
