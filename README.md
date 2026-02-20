# Infraknit-Asset-Management-V1-SNMP-Flow
# InfraKnit SNMP Architecture & Flow

Complete reference for how InfraKnit discovers, registers, and polls SNMP devices.

---

## Table of Contents

1. [High-Level Architecture](#1-high-level-architecture)
2. [OID Reference](#2-oid-reference)
3. [Network Discovery — Auto-Detection (v1/v2c)](#3-network-discovery--auto-detection-v1v2c)
4. [SNMP Registration Flow](#4-snmp-registration-flow)
5. [Background Poller Architecture](#5-background-poller-architecture)
6. [SNMP Version Handling (v1, v2c, v3)](#6-snmp-version-handling-v1-v2c-v3)
7. [Data Collection Details](#7-data-collection-details)
8. [Failure Handling & Auto-Disable](#8-failure-handling--auto-disable)
9. [SNMP Asset Exclusion from Deployments](#9-snmp-asset-exclusion-from-deployments)
10. [File Map](#10-file-map)

---

## 1. High-Level Architecture

```
                    +-------------------+
                    |   Network Scan    |   (discovery_service.py + utils/network.py)
                    |  Port 161 probe   |
                    |  v2c then v1      |
                    |  raw UDP packets  |
                    +--------+----------+
                             |
                    detects snmp_capable=True
                    stores snmp_detected_version, snmp_working_community
                             |
                             v
                    +-------------------+
                    | DiscoveredDevice  |   (models/discovery.py)
                    |  snmp_capable     |
                    |  snmp_info JSON   |
                    +--------+----------+
                             |
                    User clicks "Register SNMP" in UI
                             |
                             v
                    +-------------------+
                    |  POST /api/v1/    |   (api/snmp.py)
                    |  snmp/devices/    |
                    |  {id}/register    |
                    |                   |
                    |  validates with   |
                    |  pysnmp (async)   |
                    +--------+----------+
                             |
               creates Asset (protocol="snmp")
               creates/updates SnmpCredential (encrypted)
                             |
                             v
          +------------------+-------------------+
          |                                      |
          v                                      v
  +----------------+                   +-------------------+
  | Asset          |                   | SnmpCredential    |  (models/snmp.py)
  | protocol=snmp  |                   | snmp_version      |
  | agent_id=NULL  |                   | community_encr.   |
  | last_seen      |                   | v3_* fields       |
  +----------------+                   | snmp_registered   |
          |                            | last_*_poll times |
          |                            +--------+----------+
          |                                     |
          |            Background poller picks up
          |            (snmp_registered=True, asset_id!=NULL)
          |                                     |
          v                                     v
  +------------------------------------------------+
  |         snmp_collector_service.py               |
  |  run_poll_cycle() — called every 60s            |
  |                                                 |
  |  asyncio.gather() with Semaphore(10)            |
  |  up to 10 devices polled in parallel            |
  |                                                 |
  |  Per device (_poll_single_cred):                |
  |    Heartbeat (2 min) — GET sysUpTime            |
  |    Metrics   (5 min) — WALK CPU/mem/disk/net    |
  |    Inventory (6 hr)  — WALK software/hw/os/if   |
  +-----+------------------+--------------+---------+
        |                  |              |
        v                  v              v
  +-----------+    +-------------+   +------------------+
  | Asset     |    | Metric      |   | SoftwareInventory|
  | last_seen |    | agent_id=   |   | HardwareInventory|
  | status    |    |   NULL      |   | OSInfo           |
  +-----------+    | asset_id=   |   | NetworkInterface |
                   |   set       |   +------------------+
                   +-------------+
```

---

## 2. OID Reference

### 2.1 Heartbeat Tier (every 2 minutes)

| OID Name | OID String | Operation | Purpose |
|----------|-----------|-----------|---------|
| sysUpTime | `1.3.6.1.2.1.1.3.0` | GET | Device alive check. Returns TimeTicks (1/100th sec). If responds, asset is ACTIVE. |

### 2.2 Metrics Tier (every 5 minutes)

| OID Name | OID String | Operation | What We Get |
|----------|-----------|-----------|-------------|
| sysUpTime | `1.3.6.1.2.1.1.3.0` | GET | Uptime in TimeTicks, divided by 100 for seconds |
| hrProcessorLoad | `1.3.6.1.2.1.25.3.3.1.2` | WALK | Per-CPU load percentage, averaged into `cpu_percent` |
| hrStorageTable | `1.3.6.1.2.1.25.2.3` | WALK | Memory and disk usage (see sub-OID breakdown below) |
| ifTable | `1.3.6.1.2.1.2.2` | WALK | `ifInOctets` + `ifOutOctets` summed for `net_bytes_recv/sent` |

**hrStorageTable Sub-OIDs** (parsed from walk results by suffix):

| Sub-OID | Suffix | Field | How It's Used |
|---------|--------|-------|---------------|
| hrStorageType | `.2` | Storage type OID | Type classification |
| hrStorageDescr | `.3` | Description string | Identifies RAM vs disk: `"ram"`, `"physical memory"` = memory; `"/"`, `":"`, `"disk"` = disk |
| hrStorageAllocationUnits | `.4` | Block size (bytes) | Multiplied with size/used for byte values |
| hrStorageSize | `.5` | Total blocks | `total_bytes = size * alloc_units` |
| hrStorageUsed | `.6` | Used blocks | `used_bytes = used * alloc_units`, `pct = used/total * 100` |

**ifTable Sub-OIDs** (for network byte counters):

| Sub-OID | Suffix | What It Returns |
|---------|--------|-----------------|
| ifInOctets | `.2.2.1.10` | Bytes received per interface, summed across all interfaces |
| ifOutOctets | `.2.2.1.16` | Bytes sent per interface, summed across all interfaces |

### 2.3 Inventory Tier (every 6 hours)

| OID Name | OID String | Operation | What We Get |
|----------|-----------|-----------|-------------|
| sysDescr | `1.3.6.1.2.1.1.1.0` | GET | Full system description. Parsed for OS name, version, architecture |
| sysName | `1.3.6.1.2.1.1.5.0` | GET | Hostname. Written to `asset.hostname` and `asset.name` |
| sysLocation | `1.3.6.1.2.1.1.6.0` | GET | Physical location. Stored in `asset.notes` as `"SNMP Location: ..."` |
| sysContact | `1.3.6.1.2.1.1.4.0` | GET | Admin contact info (fetched, not stored) |
| hrMemorySize | `1.3.6.1.2.1.25.2.2.0` | GET | Total RAM in KB. Converted to GB for `HardwareInventory.memory_total_gb` |
| hrSWInstalledName | `1.3.6.1.2.1.25.6.3.1.2` | WALK | All installed software names. Bulk-upserted into `SoftwareInventory` |
| ifTable | `1.3.6.1.2.1.2.2` | WALK | Network interfaces. Written to `NetworkInterface` table |

**ifTable Sub-OIDs** (for interface inventory):

| Sub-OID | Suffix | Stored As |
|---------|--------|-----------|
| ifDescr | `.2.2.1.2` | `NetworkInterface.name` |
| ifSpeed | `.2.2.1.5` | `NetworkInterface.speed_mbps` (raw value / 1,000,000) |
| ifOperStatus | `.2.2.1.8` | `NetworkInterface.is_up` (true if val is `"1"` or contains `"up"`) |
| ifPhysAddress | `.2.2.1.6` | `NetworkInterface.mac_address` (hex encoded) |

**sysDescr Parsing Logic** (in `_collect_os_info`):

| Pattern in sysDescr | os_name | os_version | os_arch |
|---------------------|---------|------------|---------|
| `"linux"` | Linux | Extracted via regex `linux\s+\S+\s+([\d.]+\S*)` | - |
| `"windows"` | Windows | - | - |
| `"cisco"` | Cisco IOS | - | - |
| `"x86_64"` or `"amd64"` | - | - | x86_64 |
| `"aarch64"` or `"arm64"` | - | - | arm64 |
| `"i686"` or `"i386"` | - | - | x86 |

### 2.4 Device-Type Specific OIDs (Discovery Only)

| OID Name | OID String | Used During | Purpose |
|----------|-----------|-------------|---------|
| prtSerialNumber | `1.3.6.1.2.1.43.5.1.1.17.1` | Discovery scan | Printer serial. If present, device tagged as printer |
| prtMarkerSuppliesLevel | `1.3.6.1.2.1.43.11.1.1.9.1.1` | Discovery scan | Current toner/ink level |
| prtMarkerSuppliesMaxCap | `1.3.6.1.2.1.43.11.1.1.8.1.1` | Discovery scan | Max toner/ink capacity |
| ipForwarding | `1.3.6.1.2.1.4.1.0` | Discovery scan | If `"1"`, device is routing (router classification signal) |

### 2.5 Legacy Polling Tier Groups

These exist for backward compatibility and are used by `get_oids_for_poll()`:

| Tier | OIDs Included |
|------|---------------|
| `LIGHT_POLL_OIDS` | sysUpTime only |
| `MEDIUM_POLL_OIDS` | All SYSTEM_OIDS + INTERFACE_OIDS |
| `FULL_POLL_OIDS` | All SYSTEM_OIDS + INTERFACE_OIDS + HOST_RESOURCE_OIDS |

Device-type extras merged on top: `printer` adds printer OIDs, `router` adds routing OIDs, `server` adds host resource OIDs.

---

## 3. Network Discovery — Auto-Detection (v1/v2c)

During a network scan, SNMP version detection uses **raw hand-built UDP packets** (no pysnmp dependency). This runs inside `utils/network.py`.

### 3.1 Flow

```
scan_single_host(ip)
  |
  +-- Port scan detects port 161 open (TCP or UDP)
  |
  +-- get_snmp_info(ip, communities=["public","private","community"])
        |
        +-- For each community string:
        |     |
        |     +-- Try v2c first:
        |     |     build_snmp_v2c_get_request(sysDescr OID, community)
        |     |       version byte = 0x01 (v2c)
        |     |     Send raw UDP packet to port 161
        |     |     parse_snmp_response()
        |     |
        |     +-- If no response, fall back to v1:
        |     |     build_snmp_get_request(sysDescr OID, community)
        |     |       version byte = 0x00 (v1)
        |     |     Send raw UDP packet to port 161
        |     |     parse_snmp_response()
        |     |
        |     +-- If sysDescr returned (device responded):
        |           Use the working version for remaining GETs:
        |             sysName, sysLocation, sysContact, sysUpTime
        |             ipForwarding (router detection)
        |             prtSerialNumber (printer detection)
        |           Return {community, version, sysDescr, sysName, ...}
        |
        +-- Result stored on DiscoveredDevice:
              snmp_capable = True
              snmp_detected_version = "v1" or "v2c"
              snmp_working_community = "public" (whichever worked)
              snmp_info = JSON blob of all collected OID values
```

### 3.2 Raw Packet Structure

Both v1 and v2c use the same BER-encoded ASN.1 structure. The only difference is the version byte:

```
SEQUENCE (0x30) {
  version:    INTEGER (0x02) -> 0x00 for v1, 0x01 for v2c
  community:  OCTET STRING (0x04) -> "public" (ASCII)
  PDU:        GET-REQUEST (0xA0) {
    request-id:    INTEGER (0x02)
    error-status:  INTEGER (0x02) -> 0
    error-index:   INTEGER (0x02) -> 0
    varbind-list:  SEQUENCE (0x30) {
      SEQUENCE (0x30) {
        oid:   OBJECT IDENTIFIER (0x06) -> encoded OID bytes
        value: NULL (0x05, 0x00)
      }
    }
  }
}
```

The hardcoded probe in `get_udp_probe(161)` is a pre-built v1 GET for sysDescr with community `"public"`:

```python
b'\x30\x26\x02\x01\x00\x04\x06public\xa0\x19...'
```

### 3.3 Why v2c Is Tried First

- v2c supports **GetBulk** (more efficient for walks)
- v2c has **better error reporting** (more granular error codes)
- v2c supports **64-bit counters** (Counter64 type)
- v2c is backward-compatible: most devices that support v1 also support v2c
- If v2c fails, v1 is tried as fallback

### 3.4 Why v3 Is NOT Auto-Detected

- v3 requires a **username** (there's no default to guess)
- v3 may require **auth/priv passwords** that can't be brute-forced safely
- Auto-probing v3 could trigger security lockouts on devices
- v3 is configured manually by the user during registration

---

## 4. SNMP Registration Flow

**Endpoint**: `POST /api/v1/snmp/devices/{device_id}/register`
**File**: `api/snmp.py`

### 4.1 Step-by-Step

```
1. User provides:
   - version: "v1", "v2c", or "v3"
   - community (for v1/v2c)
   - v3_username, v3_security_level, v3_auth_protocol,
     v3_auth_password, v3_priv_protocol, v3_priv_password (for v3)
   - timeout (default 2s), retries (default 1)

2. VALIDATE with pysnmp (async):
   GET sysDescr (1.3.6.1.2.1.1.1.0) -> MUST succeed
   GET sysName  (1.3.6.1.2.1.1.5.0) -> optional
   If no sysDescr response -> HTTP 400 error

3. CHECK for existing SnmpCredential for this device_id

4. CREATE Asset (protocol="snmp"):
   - name = sysName or hostname or IP address
   - hostname = sysName or device hostname
   - asset_type = mapped from device classification
       computer -> DESKTOP, server -> SERVER, others -> OTHER
   - os_name = parsed from sysDescr
       "linux" -> Linux, "windows" -> Windows, "cisco" -> Cisco IOS
       "junos" -> Junos, "freebsd" -> FreeBSD
   - status = ACTIVE
   - manufacturer/model/serial from discovery data
   - notes = "SNMP registered (IP: x.x.x.x)"

5. SAVE SnmpCredential (encrypted at rest):
   For v1/v2c:
     community_encrypted = encrypt(community)
     All v3_* fields cleared to NULL
   For v3:
     community_encrypted = NULL
     v3_username = plaintext username
     v3_auth_password_encrypted = encrypt(auth_password)
     v3_priv_password_encrypted = encrypt(priv_password)
   Common:
     snmp_registered = True
     snmp_auth_fail_count = 0
     snmp_last_validated_at = now

6. LINK device to asset:
   device.matched_asset_id = asset.id
   device.snmp_capable = True

7. RESPONSE: {success: true, asset_id, sys_descr, sys_name}
```

### 4.2 What Happens After Registration

The background poller (`snmp_poll_loop` in `main.py`) runs every 60 seconds. It queries:

```sql
SELECT * FROM snmp_credentials
WHERE snmp_registered = TRUE AND asset_id IS NOT NULL
```

Any newly registered device is automatically picked up on the next cycle.

---

## 5. Background Poller Architecture

**Entry point**: `main.py` -> `snmp_poll_loop()` (asyncio task, every 60s)
**Worker**: `services/snmp_collector_service.py` -> `SnmpCollectorService`

### 5.1 Poll Cycle

```python
async def run_poll_cycle(self):
    creds = db.query(SnmpCredential).filter(
        snmp_registered == True,
        asset_id IS NOT NULL,
    ).all()

    semaphore = asyncio.Semaphore(10)   # max 10 concurrent devices

    async def poll_device(cred):
        async with semaphore:
            await self._poll_single_cred(cred, now)

    await asyncio.gather(
        *[poll_device(c) for c in creds],
        return_exceptions=True,          # one failure doesn't kill all
    )

    self.db.commit()                     # single commit for all writes
```

### 5.2 Per-Device Logic (`_poll_single_cred`)

```
For each SnmpCredential:
  |
  +-- Build pysnmp credentials (decrypt from DB)
  +-- Get device IP (_get_ip: prefer device.ip_address, fallback asset.hostname)
  |
  +-- Is heartbeat due? (last_heartbeat_poll + 2min < now)
  |     YES -> _poll_heartbeat()
  |             GET sysUpTime
  |             Success -> asset.status=ACTIVE, asset.last_seen=now
  |             Failure -> _record_failure()
  |
  +-- Is metrics due? (last_metrics_poll + 5min < now)
  |     YES -> _poll_metrics()
  |             GET sysUpTime -> uptime_seconds
  |             WALK hrProcessorLoad -> average cpu_percent
  |             WALK hrStorageTable -> memory + disk metrics
  |             WALK ifTable -> net_bytes_recv/sent
  |             INSERT Metric(agent_id=NULL, asset_id=X, ...)
  |
  +-- Is inventory due? (last_inventory_poll + 6hr < now)
        YES -> _poll_inventory()
                _collect_os_info()     -> GET sysDescr/sysName/sysLocation -> OSInfo
                _collect_software()    -> WALK hrSWInstalledName -> SoftwareInventory (bulk)
                _collect_hardware()    -> GET hrMemorySize -> HardwareInventory
                _collect_network_interfaces() -> WALK ifTable -> NetworkInterface
```

### 5.3 Interval Check

```python
def _is_due(last_poll, interval, now):
    if last_poll is None:
        return True                  # never polled -> always due
    return (now - last_poll) >= interval
```

Intervals:
- **Heartbeat**: 2 minutes
- **Metrics**: 5 minutes
- **Inventory**: 6 hours

Since the loop runs every 60s, and `_is_due` checks each tier's last poll timestamp, a device might get heartbeat checked every 2 cycles but inventory only once every ~360 cycles.

### 5.4 Offline Detection

Separate from the poller, `check_snmp_offline()` runs every 120 seconds in `main.py`:

```python
stale = db.query(Asset).filter(
    Asset.protocol == "snmp",
    Asset.status == AssetStatus.ACTIVE,
    Asset.last_seen < (now - 5 minutes),
).all()

for asset in stale:
    asset.status = AssetStatus.INACTIVE
```

---

## 6. SNMP Version Handling (v1, v2c, v3)

### 6.1 Two SNMP Clients

InfraKnit has **two separate SNMP clients** for different contexts:

| Client | File | Used By | Protocol |
|--------|------|---------|----------|
| Raw UDP | `utils/network.py` | Network discovery scanner | Hand-built BER packets, sync via `run_in_executor` |
| pysnmp | `utils/snmp_client.py` | Registration validation + background poller | Full pysnmp `hlapi.v3arch.asyncio` |

### 6.2 Raw UDP Client (Discovery)

Only supports **v1 and v2c**. Builds SNMP packets manually.

**v1 packet**: `build_snmp_get_request(oid, community)`
- Version byte: `0x00`
- Auth: community string in plaintext

**v2c packet**: `build_snmp_v2c_get_request(oid, community)`
- Version byte: `0x01`
- Auth: community string in plaintext
- Identical structure, just the version field differs

**Response parsing**: `parse_snmp_response(data)`
- Scans for common ASN.1 value types (OctetString `0x04`, Integer `0x02`, TimeTicks `0x43`, Counter32 `0x41`)
- Returns string representation

### 6.3 pysnmp Client (Registration + Polling)

Supports **v1, v2c, and v3**. Uses pysnmp's high-level asyncio API.

```python
# utils/snmp_client.py

def build_credentials(version, community=None, v3_params=None):
```

#### v1: `CommunityData(community, mpModel=0)`

- `mpModel=0` tells pysnmp to use SNMPv1 message processing
- Authentication: community string sent in cleartext
- No encryption, no message integrity
- Limited error codes (only 5 error types)
- 32-bit counters only

#### v2c: `CommunityData(community, mpModel=1)`

- `mpModel=1` tells pysnmp to use SNMPv2c message processing
- Authentication: community string sent in cleartext (same as v1)
- Supports GetBulk operation (efficient for walks)
- Better error reporting (more granular)
- Supports Counter64 type (64-bit counters)

#### v3: `UsmUserData(...)` — Three Security Levels

```
+------------------+------+------+------------------------------------------+
| Security Level   | Auth | Priv | pysnmp Construction                      |
+------------------+------+------+------------------------------------------+
| noAuthNoPriv     |  No  |  No  | UsmUserData(username)                    |
|                  |      |      | Messages sent with username only,        |
|                  |      |      | no crypto whatsoever                     |
+------------------+------+------+------------------------------------------+
| authNoPriv       | Yes  |  No  | UsmUserData(                             |
|                  |      |      |   username,                              |
|                  |      |      |   authKey=password,                      |
|                  |      |      |   authProtocol=MD5|SHA                   |
|                  |      |      | )                                        |
|                  |      |      | Messages authenticated (HMAC) but        |
|                  |      |      | payload is readable (not encrypted)      |
+------------------+------+------+------------------------------------------+
| authPriv         | Yes  | Yes  | UsmUserData(                             |
|                  |      |      |   username,                              |
|                  |      |      |   authKey=auth_password,                 |
|                  |      |      |   authProtocol=MD5|SHA,                  |
|                  |      |      |   privKey=priv_password,                 |
|                  |      |      |   privProtocol=DES|AES                   |
|                  |      |      | )                                        |
|                  |      |      | Messages authenticated AND encrypted     |
+------------------+------+------+------------------------------------------+
```

**Supported auth protocols**:
- `MD5` -> `usmHMACMD5AuthProtocol`
- `SHA` -> `usmHMACSHAAuthProtocol`

**Supported privacy protocols**:
- `DES` -> `usmDESPrivProtocol`
- `AES` (AES-128-CFB) -> `usmAesCfb128Protocol`

### 6.4 Credential Storage

All sensitive values are encrypted at rest using `utils/crypto.py`:

| Version | Stored Fields | Encrypted? |
|---------|--------------|------------|
| v1/v2c | `community_encrypted` | Yes (Fernet) |
| v3 | `v3_username` | No (not sensitive) |
| v3 | `v3_security_level` | No |
| v3 | `v3_auth_protocol` | No |
| v3 | `v3_auth_password_encrypted` | Yes (Fernet) |
| v3 | `v3_priv_protocol` | No |
| v3 | `v3_priv_password_encrypted` | Yes (Fernet) |

Decryption happens only at poll time inside `_build_credentials()`.

---

## 7. Data Collection Details

### 7.1 Where SNMP Data Gets Stored

SNMP data goes into the **same tables** that agent-based assets use. The difference is `agent_id=NULL`:

| Table | From Agent | From SNMP |
|-------|-----------|-----------|
| `metrics` | `agent_id=X, asset_id=Y` | `agent_id=NULL, asset_id=Y` |
| `snapshots` | `agent_id=X, asset_id=Y` | Not used by SNMP |
| `software_inventory` | `asset_id=Y` | `asset_id=Y, install_source="snmp"` |
| `hardware_inventory` | `asset_id=Y` | `asset_id=Y` (memory only from SNMP) |
| `os_info` | `asset_id=Y` | `asset_id=Y` (parsed from sysDescr) |
| `network_interfaces` | `asset_id=Y` | `asset_id=Y` |
| `assets` | `protocol="agent"` | `protocol="snmp"` |

### 7.2 Metrics Collection (_poll_metrics)

```
GET sysUpTime
  -> int(value) // 100 -> uptime_seconds

WALK hrProcessorLoad (1.3.6.1.2.1.25.3.3.1.2)
  -> list of per-CPU percentages
  -> average -> cpu_percent

WALK hrStorageTable (1.3.6.1.2.1.25.2.3)
  -> _parse_storage_metrics():
     For each storage entry:
       total_bytes = hrStorageSize * hrStorageAllocationUnits
       used_bytes  = hrStorageUsed * hrStorageAllocationUnits
       pct = used_bytes / total_bytes * 100
       If description contains "ram"/"physical memory"/"real memory":
         -> memory_total, memory_used, memory_percent
       If description contains "/"/":" /"disk"/"storage":
         -> disk_total, disk_used, disk_free, disk_percent
         (keeps largest disk partition if multiple)

WALK ifTable (1.3.6.1.2.1.2.2)
  -> _parse_network_counters():
     Sum all ifInOctets  (.2.2.1.10) -> net_bytes_recv
     Sum all ifOutOctets (.2.2.1.16) -> net_bytes_sent

INSERT INTO metrics (
  agent_id=NULL, asset_id=X,
  cpu_percent, memory_total, memory_used, memory_percent,
  disk_total, disk_used, disk_free, disk_percent,
  net_bytes_recv, net_bytes_sent, uptime_seconds,
  collected_at=now
)
```

### 7.3 Inventory Collection (_poll_inventory)

Runs every 6 hours. Collects four categories:

**OS Info** (`_collect_os_info`):
- GET sysDescr, sysName, sysLocation
- Parse sysDescr for OS name/version/architecture using regex
- Update `asset.hostname` and `asset.name` from sysName
- Upsert `OSInfo` record
- Store location in `asset.notes`

**Software** (`_collect_software`):
- WALK hrSWInstalledName (all installed package names)
- Bulk query: fetch all existing `SoftwareInventory` for this asset in one `IN()` query
- For each name: update `last_seen` if exists, create new with `install_source="snmp"` if not

**Hardware** (`_collect_hardware`):
- GET hrMemorySize (total RAM in KB)
- Convert to GB, store in `HardwareInventory.memory_total_gb` and `asset.ram_total_gb`

**Network Interfaces** (`_collect_network_interfaces`):
- WALK ifTable
- Parse per-interface: name (ifDescr), speed (ifSpeed), status (ifOperStatus), MAC (ifPhysAddress)
- Upsert `NetworkInterface` records per interface name

### 7.4 SNMP GET vs WALK

| Operation | pysnmp Function | What It Does |
|-----------|----------------|--------------|
| GET | `get_cmd()` | Fetch a single OID value. One request, one response. |
| WALK | `next_cmd()` in loop | GETNEXT traversal. Starts at base OID, iterates through all sub-OIDs until the response OID no longer starts with the base OID. Returns list of `(oid, value)` tuples. |

The walk implementation in `utils/snmp_client.py`:
```python
async def snmp_walk(ip, credentials, base_oid, timeout=2):
    while True:
        oid, val = await next_cmd(...)
        if not oid.startswith(base_oid):
            break  # left the subtree
        results.append((oid, val))
    return results
```

---

## 8. Failure Handling & Auto-Disable

### 8.1 Per-Poll Failure Recording

In `_record_failure(cred, error)`:

```
If error contains "auth" or "credentials":
  cred.last_poll_status = "auth_fail"
  cred.snmp_auth_fail_count += 1
  If count >= 3:
    cred.snmp_registered = False    # AUTO-DISABLE
    Log: "Device {id}: disabled after {count} auth failures"

Else:
  cred.last_poll_status = "timeout"
  (auth_fail_count NOT incremented)
```

### 8.2 Success Resets

On any successful poll:
```python
cred.snmp_auth_fail_count = 0
cred.last_poll_status = "success"
```

### 8.3 Error Isolation

With `asyncio.gather(*tasks, return_exceptions=True)`:
- Each device is polled independently
- A timeout/crash on device A does not affect device B
- Exceptions are returned as results, not raised
- The single `db.commit()` at the end persists all successes

### 8.4 Heartbeat Failure

If `_poll_heartbeat` gets no sysUpTime response:
- Calls `_record_failure(cred, "heartbeat timeout")`
- `last_poll_status = "timeout"` (no auth fail increment)
- Asset status stays whatever it was (not immediately marked inactive)
- The separate `check_snmp_offline()` task handles marking inactive after 5 minutes of no `last_seen` update

---

## 9. SNMP Asset Exclusion from Deployments

SNMP assets are **not deployable** — they have no agent to execute jobs.

### 9.1 Job Service (`services/job_service.py`)

In `create_bulk_jobs()`:
```python
agents = db.query(Agent).filter(Agent.id.in_(agent_ids), ...).all()

for agent in agents:
    if agent.asset and agent.asset.protocol == "snmp":
        snmp_skipped += 1
        continue   # Skip this agent
    valid_agents.append(agent)
```

### 9.2 Service Pack Service (`services/service_pack_service.py`)

In `deploy_service_pack()`:
```python
agents = db.query(Agent).filter(Agent.id.in_(agent_ids)).all()

for agent in agents:
    if agent.asset and agent.asset.protocol == "snmp":
        snmp_skipped += 1
        continue
```

The `snmp_skipped` count is included in the deployment response.

### 9.3 Asset API (`api/assets.py`)

Every asset response includes a `deployable` boolean:
```python
asset_data["deployable"] = (
    asset.protocol == "agent"
    and asset.agent_id is not None
)
```

SNMP assets always get `deployable: false`. The frontend uses this to hide deploy buttons.

---

## 10. File Map

```
Master-Backend/
  |
  +-- main.py
  |     snmp_poll_loop()           -> background task, calls collector every 60s
  |     check_snmp_offline()       -> marks SNMP assets inactive after 5min
  |     Migration shims            -> ALTER metrics/snapshots agent_id to NULL
  |
  +-- api/
  |     snmp.py                    -> /validate, /register, /unregister, /poll, /data, /devices
  |
  +-- models/
  |     snmp.py                    -> SnmpCredential model (encrypted creds, poll timestamps)
  |     asset.py                   -> Asset model (protocol="snmp" for SNMP assets)
  |     metrics.py                 -> Metric model (agent_id=NULL for SNMP)
  |
  +-- schemas/
  |     snmp.py                    -> Pydantic schemas for SNMP API requests/responses
  |
  +-- services/
  |     snmp_collector_service.py  -> SnmpCollectorService (parallel poller, 3-tier collection)
  |     discovery_service.py       -> Stores snmp_capable/snmp_detected_version on DiscoveredDevice
  |     job_service.py             -> Filters out SNMP assets from bulk job creation
  |     service_pack_service.py    -> Filters out SNMP assets from service pack deployment
  |
  +-- utils/
        snmp_client.py             -> pysnmp async client (GET, WALK, build_credentials for v1/v2c/v3)
        snmp_oids.py               -> All OID definitions organized by polling tier
        network.py                 -> Raw UDP SNMP client (discovery), get_snmp_info(), v1/v2c auto-detect
        crypto.py                  -> encrypt_credential / decrypt_credential (Fernet)
        classification_rules.py    -> SNMP_RULES for device type classification from sysDescr
```
