# Assessment Methodology

**Assessment date:** 2026-12-04  
**Assessment interface:** `wlp1s0`, `172.16.3.49/22`  
**Primary network:** `172.16.0.0/22`  
**Assessment type:** unauthenticated network discovery and service exposure review

## Work performed

1. Identified the local interface, route, and directly connected IPv4 network.
2. Ran Nmap host discovery across all 1,024 addresses in `172.16.0.0/22`; 297 hosts responded.
3. Scanned the responding hosts for TCP services commonly used by IP cameras, NVRs, and XVRs:
   - Web management: `80`, `81`, `82`, `88`, `443`, `8000`, `8001`, `8080`, `8081`, `8443`, `8888`
   - Streaming: `554`, `8554`
   - Vendor protocols: `34567`, `37777`
   - Supporting services: `21`, `22`, `23`, `53`, `631`, `1883`, `5000`, `5001`, `9000`, `9100`
4. Sent an ONVIF WS-Discovery probe for `NetworkVideoTransmitter` devices to `239.255.255.250:3702/udp`.
5. Sent an SSDP `M-SEARCH` request to `239.255.255.250:1900/udp`.
6. Fingerprinted candidate services with Nmap service detection and safe HTTP, TLS, and RTSP scripts.
7. Collected unauthenticated HTTP, ONVIF, RTSP, and UPnP responses from camera-like devices.
8. Checked representative vendor endpoints without credentials:
   - Hikvision: `/ISAPI/System/deviceInfo`, `/Streaming/Channels/101`
   - Dahua: `/cgi-bin/magicBox.cgi?action=getSystemInfo`, ONVIF `GetDeviceInformation`, RTSP `/`

## Reproduction

From `/home/anouar/cam`:

```bash
nmap -sn -n -e wlp1s0 --max-retries 2 --host-timeout 20s \
  -oA camera-security-briefing/raw/network-discovery 172.16.0.0/22

awk '/Status: Up/{print $2}' \
  camera-security-briefing/raw/network-discovery.gnmap \
  > camera-security-briefing/raw/live-hosts.txt

nmap -Pn -n -sT --open -T4 --max-retries 1 --host-timeout 20s \
  -p 21,22,23,53,80,81,82,88,443,554,631,1883,5000,5001,8000,8001,8080,8081,8443,8554,8888,9000,9100,34567,37777 \
  -iL camera-security-briefing/raw/live-hosts.txt \
  -oA camera-security-briefing/raw/camera-ports

python3 camera-security-briefing/scripts/multicast_discovery.py \
  --local-ip 172.16.3.49 --seconds 8 \
  --output-dir camera-security-briefing/raw

python3 camera-security-briefing/scripts/unauthenticated_checks.py
```

## Limits

- This was a single-network, point-in-time review. Devices in other VLANs/subnets, devices that block discovery, and cameras attached only to an NVR's private PoE interfaces may not appear.
- `172.16.2.0` is a valid host address inside the `/22`; it is not the subnet's network address.
- No passwords, default credentials, or brute-force checks were used.
- No exploit attempts, denial-of-service tests, configuration changes, firmware changes, or stream recording were performed.
- Open ports and old component banners are exposure indicators, not proof of a specific vulnerability.
- Exact firmware versions were not available from the tested unauthenticated endpoints. CVE matching requires an authenticated configuration/firmware review or vendor inventory.
- A `401 Unauthorized` result only applies to the tested endpoint and request; it does not prove that every stream or API endpoint is protected.
