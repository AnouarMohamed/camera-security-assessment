# Possible Weaknesses and Next Checks

The items below are **not confirmed vulnerabilities**. They are prioritized hypotheses based on the exposed services and device classes. Validate them through the authorized administrative interface and controlled testing before reporting them as findings.

| Priority | Possible weakness | Devices / evidence | Validation needed |
|---|---|---|---|
| 1 | Default, weak, shared, or orphaned accounts | No credential testing was performed on any device. | Compare accounts with the asset/administrator inventory; verify defaults were removed, passwords are unique, and old installers/vendors no longer have access. |
| 2 | Model/firmware-specific known vulnerabilities | Exact Dahua models and one Hikvision model are known; exact firmware versions are not. | Record firmware/build numbers and compare with current Dahua/Hikvision security bulletins and CVE records. Do not infer a CVE from model alone. |
| 3 | Excessive vendor-protocol attack surface | Dahua `37777`; Hikvision `8000` and `8443`. | Confirm whether each service is required, which clients need it, whether encryption is enabled, and whether ACLs restrict it to VMS hosts. |
| 4 | RTSP authorization gaps on alternate paths or channels | Tested Dahua `/` and Hikvision `/Streaming/Channels/101` required authentication on four devices; `172.16.2.49` did not respond meaningfully. | Enumerate authorized channel mappings and test each channel as anonymous, viewer, operator, and administrator. Check substreams and vendor-specific URL forms without accessing unrelated footage. |
| 5 | ONVIF privilege or configuration weaknesses | Dahua ONVIF discovery is exposed; tested device-information requests returned `401`. | Audit ONVIF users separately from admin users; test Profile G/S/T authorization, anonymous access, write operations, and whether discovery can be limited to VMS hosts. |
| 6 | Offline password attack after captured Digest exchanges | Digest MD5 challenges were observed on cleartext HTTP services. | Confirm strong unique passwords, disable HTTP, require protected management paths, and review logs for unexpected authentication challenges or retries. |
| 7 | Weak session management or browser-side exposure | Login applications are reachable; Dahua CSP permits `unsafe-inline` and `unsafe-eval`. | With authorized test accounts, inspect cookie attributes, token storage, logout/invalidation, session timeout, CSRF defenses, and cross-origin behavior. |
| 8 | Unnecessary UPnP/NAT traversal or multicast exposure | Hikvision UPnP/SSDP is enabled on `172.16.3.44`; Dahua ONVIF multicast discovery is enabled. | Check router/NAT mappings and device UPnP settings. Disable automatic port mapping and restrict discovery to required networks. |
| 9 | Remote cloud/P2P or vendor-account exposure | Network scans do not reveal outbound P2P configuration. | Review remote-access, DDNS, cloud, P2P, mobile-app, and vendor-account settings; disable unused services and audit linked accounts. |
| 10 | Inadequate login throttling and monitoring | No lockout or logging tests were performed. | Review lockout/backoff, CAPTCHA/rate limits, centralized syslog, alerting, retained audit logs, and notification of repeated failures or configuration changes. |
| 11 | Outdated embedded software components | Hikvision UPnP advertises Linux `4.19.148` and Portable SDK `1.6.18`; web static-content dates are also visible. | Obtain vendor firmware/package status. Embedded vendors may backport fixes, so a banner alone is insufficient to call a component vulnerable. |
| 12 | Unencrypted backups, exports, or configuration files | Not tested over the network. | Review export/backup permissions, encryption, storage, retention, and whether configuration exports contain reusable credentials or secrets. |
| 13 | Weak physical/PoE/recorder boundary | Cameras behind recorder PoE interfaces would not appear in this network scan. | Inventory physical camera connections and switch ports; verify unused ports are disabled and recorder management is not bridged unnecessarily to camera-only networks. |
| 14 | Unresolved device `172.16.2.49` has service/availability problems | HTTPS timed out and RTSP returned an empty response despite open ports and a Hikvision certificate. | Confirm device role and health, inspect logs/resources, and repeat tests with documented endpoints. Do not classify the behavior as a vulnerability without further evidence. |

## Recommended authenticated review order

1. Export the authorized asset list: camera/NVR/XVR IP, MAC, serial, model, firmware, location, owner, and attached-camera mapping.
2. Resolve `172.16.0.51` and `172.16.2.49`; confirm whether any other surveillance VLANs exist.
3. Review accounts, authentication, firmware, NTP, certificates, remote access, logging, and enabled services.
4. Test anonymous and role-based access to every documented web, ONVIF, RTSP, and vendor-control endpoint.
5. Match exact firmware builds against vendor advisories, then test only applicable vulnerabilities in a controlled maintenance window.
6. Retest from an ordinary user VLAN after segmentation fixes to verify that only intended viewing services remain reachable.
