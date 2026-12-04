# Device Inventory

## Confirmed Dahua XVR — `172.16.2.0`

- **Model:** `DH-XVR5232AN-4KL-I3`
- **MAC:** `e0:2e:fe:aa:67:85`
- **Identification:** ONVIF WS-Discovery returned `NetworkVideoTransmitter`, `tds:Device`, Dahua name, exact hardware model, and ONVIF Profiles G, S/streaming, and T.
- **ONVIF endpoint:** `http://172.16.2.0/onvif/device_service`
- **Open camera-related ports:** `80/tcp`, `443/tcp`, `554/tcp`, `37777/tcp`
- **Services:** Dahua-style web interface, HTTPS, RTSP `Rtsp Server/3.0`, and the Dahua-associated TCP service on `37777`.
- **Authentication observed:**
  - ONVIF `GetDeviceInformation`: `401 Unauthorized`, Digest MD5.
  - Dahua `getSystemInfo`: `401 Unauthorized`, Digest MD5.
  - RTSP `OPTIONS /` and `DESCRIBE /`: `401 Unauthorized` in direct checks. Nmap's generic RTSP probe received `200 OK` for `OPTIONS`, so authorization behavior is method/request dependent.
- **TLS:** device-issued Dahua XVR certificate; subject/SAN contains `172.16.3.31`, not the current address `172.16.2.0`.
- **Clock:** measured `+3,644` seconds relative to the assessment host at the check midpoint (about 1 h 1 min ahead).
- **Primary concerns:** general-network reachability, cleartext HTTP/RTSP exposure, legacy Digest-MD5 authentication, certificate mismatch, incorrect clock, and unauthenticated model disclosure.

## Confirmed Dahua XVR — `172.16.2.199`

- **Model:** `DH-XVR5232AN-4KL-I3`
- **MAC:** `e0:2e:fe:aa:67:87`
- **Identification:** ONVIF WS-Discovery returned the same model and profile set as `172.16.2.0`.
- **ONVIF endpoint:** `http://172.16.2.199/onvif/device_service`
- **Open camera-related ports:** `80/tcp`, `443/tcp`, `554/tcp`, `37777/tcp`
- **Services:** Dahua-style web interface, HTTPS, RTSP `Rtsp Server/3.0`, and the Dahua-associated TCP service on `37777`.
- **Authentication observed:**
  - ONVIF `GetDeviceInformation`: `401 Unauthorized`, Digest MD5.
  - Dahua `getSystemInfo`: `401 Unauthorized`, Digest MD5.
  - RTSP `OPTIONS /` and `DESCRIBE /`: `401 Unauthorized` in direct checks; generic Nmap `OPTIONS` received `200 OK`.
- **TLS:** device-issued Dahua XVR certificate; subject/SAN contains `172.16.2.173`, not the current address `172.16.2.199`.
- **Clock:** measured `+3,633` seconds (about 1 h 1 min ahead).
- **Primary concerns:** same exposure class as `172.16.2.0`.

## Confirmed Hikvision NVR — `172.16.3.44`

- **Model:** `DS-8632NXI-K8`
- **Description:** Hikvision Digital Video Recorder
- **Serial number:** stored in `raw/upnp-172.16.3.44.xml`
- **MAC:** `dc:07:f8:51:e4:82`
- **Identification:** unauthenticated UPnP device description at `/upnpdevicedesc.xml`.
- **UPnP software banner:** `Linux/4.19.148`, `UPnP/1.0`, `Portable SDK for UPnP devices/1.6.18`.
- **Open camera-related ports:** `80/tcp`, `443/tcp`, `554/tcp`, `8000/tcp`, `8443/tcp`
- **Services:** web management, HTTPS, RTSP, Hikvision control on `8000`, and TLS-protected Hikvision control on `8443`.
- **Authentication observed:**
  - `/ISAPI/System/deviceInfo`: `401 Unauthorized`, Digest MD5.
  - `DESCRIBE rtsp://172.16.3.44:554/Streaming/Channels/101`: `401 Unauthorized`.
  - RTSP `/` returned `404`, which is not a meaningful authorization test for a channel.
- **TLS:** self-signed certificate with a hash-like common name and no matching current IP identity; valid dates shown as 2024-12-17 through 2034-12-15.
- **Clock:** measured exactly `+3,600` seconds (1 hour ahead).
- **Primary concerns:** general-network reachability, cleartext services, certificate mismatch, incorrect clock, and UPnP model/serial/software disclosure. The Linux banner alone does not establish an unpatched vulnerability.

## Confirmed Hikvision video appliance — `172.16.0.55`

- **Model/role:** exact model not exposed; Hikvision NVR/control device candidate.
- **MAC:** `dc:07:f8:51:e4:84`
- **Identification:** Nmap identified `8000/tcp` and `8443/tcp` as Hikvision IPCam control ports; the web interface and ISAPI Digest challenge match the Hikvision pattern observed on `172.16.3.44`.
- **Open camera-related ports:** `80/tcp`, `443/tcp`, `554/tcp`, `8000/tcp`, `8443/tcp`
- **Authentication observed:**
  - `/ISAPI/System/deviceInfo`: `401 Unauthorized`, Digest MD5.
  - `DESCRIBE rtsp://172.16.0.55:554/Streaming/Channels/101`: `401 Unauthorized`.
- **UPnP:** `/upnpdevicedesc.xml` did not return a valid device description.
- **TLS:** self-signed certificate with a hash-like common name; current IP is not represented as a usable certificate identity.
- **Clock:** measured `+18,483` seconds (about 5 h 8 min ahead), the largest observed discrepancy.
- **Primary concerns:** severe clock error plus the same management/streaming exposure and certificate issues as the other Hikvision unit.

## Hikvision-associated device — `172.16.2.49`

- **Model/role:** unresolved.
- **MAC:** `18:3d:2d:57:63:57`
- **Open ports:** `443/tcp`, `554/tcp`
- **Service fingerprint:** nginx over TLS on `443`; RTSP on `554`.
- **TLS evidence:** self-signed certificate with `O=hikvision`, `OU=hik`, and `CN=127.0.0.1`; TLS 1.3 with `TLS_AES_256_GCM_SHA384` negotiated.
- **Probe limitations:** HTTPS requests timed out, and direct RTSP requests received an empty response. Model, role, and authorization posture could not be established.
- **Next action:** validate physically/administratively, check service health, and repeat authorized web/RTSP testing with the correct device paths and credentials.

## Unresolved host — `172.16.0.51`

- **MAC:** `82:a7:33:6f:c2:33`
- **Open port:** `8000/tcp` only among the tested ports.
- **Evidence:** Nmap initially labeled the service `http-alt`; an HTTP request was closed without a response.
- **Classification:** not counted as a confirmed camera/NVR. Validate against the asset inventory before including it in the surveillance scope.

## Evidence locations

- `raw/onvif-discovery.json` — Dahua models, MACs, ONVIF profiles, UUIDs, and service URLs.
- `raw/upnp-172.16.3.44.xml` — Hikvision model, serial, and device description.
- `raw/ssdp-discovery.json` — Hikvision software banner and UPnP identifiers.
- `raw/service-fingerprinting.*` — detailed Nmap service, HTTP, RTSP, and certificate results.
- `raw/http-probes.json` and `raw/http/` — unauthenticated HTTP and ONVIF responses.
- `raw/rtsp-probes.json` and `raw/rtsp/` — RTSP responses.
- `raw/clock-check.json` — local UTC, device `Date` header, and calculated skew.
- `raw/tls-172.16.2.49.txt` — Hikvision-associated certificate and TLS negotiation.
