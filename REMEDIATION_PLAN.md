# Surveillance Security Remediation Plan

This plan is organized for the system administrator and infrastructure owners. Each item includes a verification step so remediation can be accepted objectively.

## Priority 1 — Reduce unauthorized-access paths

### 1. Isolate surveillance infrastructure

- Create a dedicated camera/NVR/XVR VLAN or VRF.
- Allow only documented VMS and administrator addresses to reach `80`, `443`, `554`, `8000`, `8443`, `37777`, and ONVIF discovery.
- Provide ordinary users with a controlled viewing application rather than direct device access.
- Block unnecessary east-west traffic and log administrative access.

**Acceptance test:** From an ordinary user-network host, direct device management, ONVIF, RTSP, and vendor-control connections fail except for explicitly approved viewing services. From the authorized VMS/admin network, required functions still work.

### 2. Remove weak/default credentials and enforce account hygiene

- Replace every default, weak, shared, installer, and orphaned account.
- Use a unique strong password per device; do not reuse the administrator password across NVRs/XVRs.
- Create named administrator accounts and separate low-privilege viewing accounts.
- Enable login throttling/lockout where supported without creating an availability risk.

**Acceptance test:** The approved weak-credential assessment list no longer authenticates, default accounts are absent or disabled, and each device has a documented accountable owner.

### 3. Inventory firmware and apply vendor fixes

- Record exact model, serial, firmware/build, attached cameras, and location for every device.
- Resolve the role and health of `172.16.2.49` and the service on `172.16.0.51`.
- Compare exact builds with current Dahua/Hikvision security bulletins.
- Test and deploy applicable firmware during a controlled maintenance window with backups and rollback.

**Acceptance test:** The asset register is complete, every device has a documented patch status, and no unsupported firmware remains without a formal exception.

## Priority 2 — Protect management and video traffic

### 4. Disable unnecessary cleartext services

- Disable HTTP where possible or enforce HTTPS before presenting authentication.
- Restrict RTSP to the surveillance/VMS network; use RTSPS/SRTP or an encrypted VMS/VPN path where supported.
- Prefer Hikvision TLS control on `8443` over cleartext `8000` after compatibility testing.
- Review the requirement for Dahua `37777` and restrict it to necessary VMS clients.

**Acceptance test:** HTTP cannot be used for authentication, sensitive management requires validated TLS, and a controlled capture of a designated test stream does not expose reusable credentials or viewable plaintext video.

### 5. Deploy usable TLS identities

- Assign stable DNS names to devices.
- Issue certificates from the organizational internal CA with correct DNS/IP SANs.
- Trust the CA on managed VMS/admin systems and replace stale self-signed certificates.

**Acceptance test:** HTTPS connections validate without bypassing warnings, certificate SANs match the current device names, and expired/wrong-host certificates are absent.

### 6. Restrict ONVIF, UPnP, and discovery

- Limit ONVIF to authorized VMS hosts.
- Disable unused UPnP/SSDP and automatic NAT port mapping.
- Disable unused ONVIF services; where required, use a protected network path because the tested Dahua ONVIF capabilities report no ONVIF TLS.

**Acceptance test:** Anonymous `GetServices`, `GetCapabilities`, media, recording, and discovery requests are unreachable from user networks, while the VMS retains only required functionality.

## Priority 3 — Preserve evidence and detect attacks

### 7. Correct clocks and NTP

- Replace manual time with the organization's reliable NTP source.
- Correct UTC, time zone, and daylight-saving settings on recorders and attached cameras.
- Alert on excessive drift and document corrections relevant to existing recordings.

**Acceptance test:** Device UTC agrees with the organizational time source within the approved tolerance; timestamps remain correct after reboot and DST changes.

### 8. Centralize logs and alerting

- Forward authentication, configuration, export, stream-access, and system events to protected central logging.
- Alert on repeated login failures, new users, firmware changes, disabled recording, and unusual export activity.
- Review audit trails after each authorized test.

**Acceptance test:** A controlled failed-login and configuration event generates a searchable central log and the intended alert within the agreed time.

## Suggested implementation order

1. Back up configurations and complete the asset/firmware inventory.
2. Change weak/default credentials and remove unused accounts.
3. Apply VLAN/ACL restrictions without interrupting VMS recording.
4. Correct NTP and certificate identities.
5. Disable unnecessary cleartext/discovery services.
6. Deploy applicable firmware and central logging.
7. Repeat the external and authenticated assessment, then close findings with dated evidence.

## Review sign-off

| Finding | Owner | Change/reference | Verification date | Status |
|---|---|---|---|---|
| CAM-01 network exposure |  |  |  | Open |
| CAM-02 cleartext/legacy authentication |  |  |  | Open |
| CAM-03 certificate identities |  |  |  | Open |
| CAM-04 incorrect clocks/manual time |  |  |  | Open |
| CAM-05 metadata disclosure |  |  |  | Open |
| CAM-06 ONVIF capability exposure |  |  |  | Open |
| Credential-spray results |  |  |  | Pending final active-test report |
