#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import configparser
import csv
import fnmatch
import getpass
import hashlib
import json
import logging
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import tempfile
import time
from urllib.parse import urlparse

try:
    import pexpect
except Exception:
    pexpect = None
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests
from requests import Session
from requests.adapters import HTTPAdapter
from requests.auth import HTTPBasicAuth
from urllib3.exceptions import InsecureRequestWarning
from urllib3.util.retry import Retry

_BaseThreadPoolExecutor = ThreadPoolExecutor

# Make Ctrl-C stop waiting on not-yet-started work instead of letting the executor hold the terminal hostage.
class ThreadPoolExecutor(_BaseThreadPoolExecutor):
    def __exit__(self, exc_type, exc, tb):
        if exc_type is KeyboardInterrupt:
            try:
                self.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                self.shutdown(wait=False)
            return False
        return super().__exit__(exc_type, exc, tb)

try:
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except Exception:
    pass

LOGIN = "/xhrlogin.jsp"
CTL_ENABLE = "/outlet_control_enable_set"
CTL_SET = "/xhroutpowstatset.jsp"
RF_PDU = "/redfish/v1/PowerEquipment/RackPDUs/{pduid}"
RF_GROUPS = "/redfish/v1/PowerEquipment/RackPDUs/{pduid}/OutletGroups"
RF_OUTLETS = "/redfish/v1/PowerEquipment/RackPDUs/{pduid}/Outlets"
RF_ROOT = "/redfish/v1"
RF_SESSION_SERVICE = "/redfish/v1/SessionService"
RF_SESSIONS = "/redfish/v1/SessionService/Sessions"
RF_SESSION_MEMBER = "/redfish/v1/SessionService/Sessions/{session_id}"
RF_MANAGER_RESET = "/redfish/v1/Managers/1/Actions/Manager.Reset"
RF_MANAGER = "/redfish/v1/Managers/1"
RF_SYSTEM = "/redfish/v1/Systems/1"
RF_ACCOUNTS = "/redfish/v1/AccountService/Accounts"
SNMP_INVENTORY_OIDS = {
    "pdu_name": ".1.3.6.1.4.1.38446.1.1.2.1.2.1",
    "pdu_location": ".1.3.6.1.4.1.38446.1.1.2.1.3.1",
    "pdu_ip_address": ".1.3.6.1.4.1.38446.1.1.2.1.5.1",
    "pdu_netmask": ".1.3.6.1.4.1.38446.1.1.2.1.6.1",
    "pdu_gateway": ".1.3.6.1.4.1.38446.1.1.2.1.7.1",
    "mac_eth0": ".1.3.6.1.4.1.38446.1.1.2.1.8.1",
    "utc_time_offset": ".1.3.6.1.4.1.38446.1.1.2.1.9.1",
    "model": ".1.3.6.1.4.1.38446.1.1.2.1.10.1",
    "serial_number": ".1.3.6.1.4.1.38446.1.1.2.1.11.1",
    "date_of_manufacture": ".1.3.6.1.4.1.38446.1.1.2.1.12.1",
    "firmware_version": ".1.3.6.1.4.1.38446.1.1.2.1.13.1",
    "firmware_timestamp": ".1.3.6.1.4.1.38446.1.1.2.1.14.1",
    "pdu_type": ".1.3.6.1.4.1.38446.1.1.2.1.15.1",
    "unit_name": ".1.3.6.1.4.1.38446.1.2.3.1.2.1",
    "snmp_outlet_count": ".1.3.6.1.4.1.38446.1.2.3.1.3.1",
    "switched_outlet_count": ".1.3.6.1.4.1.38446.1.2.3.1.4.1",
    "metered_outlet_count": ".1.3.6.1.4.1.38446.1.2.3.1.5.1",
    "input_phase_count": ".1.3.6.1.4.1.38446.1.2.3.1.6.1",
    "cb_count": ".1.3.6.1.4.1.38446.1.2.3.1.7.1",
    "max_external_sensor_count": ".1.3.6.1.4.1.38446.1.2.3.1.8.1",
    "connected_external_sensor_count": ".1.3.6.1.4.1.38446.1.2.3.1.9.1",
    "rated_voltage": ".1.3.6.1.4.1.38446.1.2.3.1.10.1",
    "rated_max_current": ".1.3.6.1.4.1.38446.1.2.3.1.11.1",
    "rated_frequency": ".1.3.6.1.4.1.38446.1.2.3.1.12.1",
    "rated_power": ".1.3.6.1.4.1.38446.1.2.3.1.13.1",
    "orientation": ".1.3.6.1.4.1.38446.1.2.3.1.14.1",
    "outlet_layout": ".1.3.6.1.4.1.38446.1.2.3.1.15.1",
    "daisy_chain_member_type": ".1.3.6.1.4.1.38446.1.2.3.1.16.1",
    "server_count": ".1.3.6.1.4.1.38446.1.2.3.1.17.1",
    "load_state": ".1.3.6.1.4.1.38446.1.2.4.1.3.1",
    "active_power_watts": ".1.3.6.1.4.1.38446.1.2.4.1.4.1",
    "apparent_power_va": ".1.3.6.1.4.1.38446.1.2.4.1.5.1",
    "peak_power_watts": ".1.3.6.1.4.1.38446.1.2.4.1.6.1",
    "peak_power_timestamp": ".1.3.6.1.4.1.38446.1.2.4.1.7.1",
    "peak_power_start_time": ".1.3.6.1.4.1.38446.1.2.4.1.8.1",
    "energy_tenths_kwh": ".1.3.6.1.4.1.38446.1.2.4.1.9.1",
    "resettable_energy_tenths_kwh": ".1.3.6.1.4.1.38446.1.2.4.1.10.1",
    "energy_start_time": ".1.3.6.1.4.1.38446.1.2.4.1.11.1",
    "outlets_energy_start_time": ".1.3.6.1.4.1.38446.1.2.4.1.12.1",
}
SNMP_OUTLET_SUBTREE_OID = ".1.3.6.1.4.1.38446.1.5"
SNMP_TEST_OIDS = {
    "pdu_name": SNMP_INVENTORY_OIDS["pdu_name"],
    "model": SNMP_INVENTORY_OIDS["model"],
    "serial_number": SNMP_INVENTORY_OIDS["serial_number"],
    "firmware_version": SNMP_INVENTORY_OIDS["firmware_version"],
    "unit_name": SNMP_INVENTORY_OIDS["unit_name"],
    "snmp_outlet_count": SNMP_INVENTORY_OIDS["snmp_outlet_count"],
}
SNMP_OUTLET_COLUMN_MAP = {
    "switched_config_name": ".1.3.6.1.4.1.38446.1.5.2.1.2",
    "startup_state_raw": ".1.3.6.1.4.1.38446.1.5.2.1.3",
    "on_delay_seconds": ".1.3.6.1.4.1.38446.1.5.2.1.4",
    "off_delay_seconds": ".1.3.6.1.4.1.38446.1.5.2.1.5",
    "reboot_duration_seconds": ".1.3.6.1.4.1.38446.1.5.2.1.6",
    "switched_number": ".1.3.6.1.4.1.38446.1.5.3.1.2",
    "switched_properties_name": ".1.3.6.1.4.1.38446.1.5.3.1.3",
    "switched_input_phase_layout": ".1.3.6.1.4.1.38446.1.5.3.1.4",
    "switched_circuit_breaker": ".1.3.6.1.4.1.38446.1.5.3.1.5",
    "switched_status_number": ".1.3.6.1.4.1.38446.1.5.4.1.2",
    "switched_status_name": ".1.3.6.1.4.1.38446.1.5.4.1.3",
    "switch_state_raw": ".1.3.6.1.4.1.38446.1.5.4.1.4",
    "control_number": ".1.3.6.1.4.1.38446.1.5.5.1.2",
    "control_name": ".1.3.6.1.4.1.38446.1.5.5.1.3",
    "control_command_raw": ".1.3.6.1.4.1.38446.1.5.5.1.4",
    "metered_config_name": ".1.3.6.1.4.1.38446.1.5.7.1.2",
    "metered_number": ".1.3.6.1.4.1.38446.1.5.8.1.2",
    "metered_properties_name": ".1.3.6.1.4.1.38446.1.5.8.1.3",
    "metered_input_phase_layout": ".1.3.6.1.4.1.38446.1.5.8.1.4",
    "metered_circuit_breaker": ".1.3.6.1.4.1.38446.1.5.8.1.5",
    "metered_power_rating": ".1.3.6.1.4.1.38446.1.5.8.1.6",
    "metered_status_number": ".1.3.6.1.4.1.38446.1.5.9.1.2",
    "metered_status_name": ".1.3.6.1.4.1.38446.1.5.9.1.3",
    "load_state_raw": ".1.3.6.1.4.1.38446.1.5.9.1.4",
    "current_hundredths_amp": ".1.3.6.1.4.1.38446.1.5.9.1.5",
    "active_power_watts": ".1.3.6.1.4.1.38446.1.5.9.1.6",
    "power_factor_raw": ".1.3.6.1.4.1.38446.1.5.9.1.7",
    "peak_power_watts": ".1.3.6.1.4.1.38446.1.5.9.1.8",
    "peak_power_timestamp": ".1.3.6.1.4.1.38446.1.5.9.1.9",
    "peak_power_start_time": ".1.3.6.1.4.1.38446.1.5.9.1.10",
    "resettable_energy_tenths_kwh": ".1.3.6.1.4.1.38446.1.5.9.1.11",
}
SNMP_OUTLET_CSV_HEADER = [
    "index", "date", "time", "host", "nickname", "requested_host", "ok", "error",
    "outlet_index", "outlet_number", "outlet_name", "switch_state", "startup_state",
    "load_state", "current_amps", "active_power_watts", "power_factor", "peak_power_watts",
    "peak_power_timestamp", "peak_power_start_time", "resettable_energy_kwh",
    "circuit_breaker", "input_phase_layout", "power_rating", "on_delay_seconds",
    "off_delay_seconds", "reboot_duration_seconds", "raw_fields",
]

XHR_HTTP_POST = "/xhrhttppost.jsp"
XHR_GET_USER_LIST = "/xhrgetuserlist.jsp"

DEFAULT_CFG = os.path.expanduser("~/.enlogic.ini")
DEFAULT_CFG_DISPLAY = "~/.enlogic.ini"
DEFAULT_HOSTS_CFG = os.path.expanduser("~/.enlogic-hosts.ini")
DEFAULT_HOSTS_CFG_DISPLAY = "~/.enlogic-hosts.ini"
DEFAULT_TIMEOUT = 10.0
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 0.5
DEFAULT_PARALLEL = 10
DEFAULT_CONNECT_TIMEOUT = 3.0
DEFAULT_READ_TIMEOUT = DEFAULT_TIMEOUT
DEFAULT_SESSION_CACHE = os.path.expanduser("~/.cache/enlogic_cli/session_cache.json")

EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_FAILED = 2
EXIT_USAGE = 3
EXIT_CONFIG = 4
EXIT_DEPENDENCY = 5
EXIT_AUTH = 6
EXIT_NETWORK = 7
EXIT_MAX_SESSIONS = 8
EXIT_BLOCKED = 9
EXIT_INTERNAL = 10
EXIT_INTERRUPTED = 130
SESSION_HARD_LIMIT = 10
DEFAULT_CHECKPOINT_DIR = tempfile.gettempdir()

# Guard the session cache with a boring little lock so parallel batch runs do not step on their own shoelaces.
# Without this, session reuse becomes a tiny race-condition rodeo, and nobody packed snacks for that.
_SESSION_CACHE_LOCK = threading.Lock()

CONFIG_HELP = f"""\
Config file (INI). Default path: {DEFAULT_CFG_DISPLAY}
Optional host nickname file: {DEFAULT_HOSTS_CFG_DISPLAY}

[auth]
user = <username>
password = <password>

[defaults]
# true -> use http://, false -> use https://
http = false
# true -> skip TLS verification, false -> verify TLS
insecure = false
# PDU ID fallback if host is not in [pduid]
pduid = 1
# First bank size for bitmask splitting (usually 24)
low_bank_max = 24
# Network tuning
timeout = 10.0
connect_timeout = 3.0
read_timeout = 10.0
retries = 3
backoff = 0.5
# Batch/fleet worker count when --parallel is not provided
parallel = 10

[hosts]
# nick -> ip or hostname
sample.pdu = 192.0.2.10
SITEA.ROOM01.PDU001 = 192.0.2.11

[host_groups]
# Use with --hosts @room01, or use wildcard selectors directly like --hosts SITEA.ROOM01.*
room01 = SITEA.ROOM01.*
test_pdus = sample.pdu, SITEA.ROOM01.PDU001

[snmp]
# Optional. If community is set, SNMP can fill inventory gaps and power SNMP-only sweeps.
# enabled=false disables all SNMP paths from the INI; --no-snmp also disables them per run.
# fallback=true lets normal inventory use SNMP to fill blanks after HTTP/Redfish/CLI.
# Requires snmpget/snmpwalk from the net-snmp package when SNMP actions are used.
enabled = true
fallback = true
community =
version = 2c
timeout = 1.0
retries = 0

[pduid]
# per-host PDU id override (nickname or IP)
sample.pdu = 2

Notes:
- Logging/CSV via CLI flags (--log-file, --csv, --csv-header).
- Use 'examples' to see common scenarios; long-form docs stay in the package files.
- Use 'config --help' and 'config <subcommand> --help' for first-time setup commands.
- Use 'user --help', 'logs --help', 'restart --help', and 'health-check --help' for SSH CLI-backed workflows.
- Globals first, then action. Example:
  encli.py --user u --password p --insecure --host 192.0.2.1 list
"""

EXAMPLES_TEXT = """\
# Examples

## Setup

```bash
encli.py --config ~/.enlogic.ini setup
encli.py setup hosts
```

Install optional client tools used by SNMP and SSH CLI-backed actions:

```bash
sudo apt install snmp openssh-client python3-pexpect
```

## Outlet listing

```bash
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 list
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 list --table-preset webui
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 list --port 8
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 list --label "PSU1"
```

## Outlet control

```bash
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 on --port 3 5 7
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 off --all
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 reboot --port 8
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 multi on --port 3 5 7
```

## Batch outlet operations

```bash
encli.py --user USER --password PASSWORD --insecure --parallel 10 batch list --host-file hosts.txt --all --csv /tmp/pdu_outlets.csv
encli.py --user USER --password PASSWORD --insecure --parallel 10 batch reboot --hosts 192.0.2.10 192.0.2.11 --port 8
encli.py --user USER --password PASSWORD --insecure batch poweronstate --hosts 192.0.2.10 192.0.2.11 --state lastknown --port 1 2
encli.py --user USER --password PASSWORD --insecure batch outletgroups --host-file hosts.txt --group-action list
```

## Restart and wait for services

```bash
encli.py --user USER --password PASSWORD --host 192.0.2.10 restart --method cli --wait-online
encli.py --user USER --password PASSWORD --host 192.0.2.10 restart --method auto --wait-online --wait-mode services
encli.py --user USER --password PASSWORD --host 192.0.2.10 restart --method redfish --wait-online --wait-web-port 443 --wait-ssh-port 22
```

`--wait-online` requires both web and SSH service checks by default. Ping-only mode exists,
but it is not the default because a device that only answers ICMP is not meaningfully ready.

## Host selectors and groups

```ini
[hosts]
SITEA.ROOM01.PDU001 = 198.51.100.11
SITEA.ROOM01.PDU002 = 198.51.100.12
SITEA.ROOM02.PDU001 = 198.51.100.21

[host_groups]
room01 = SITEA.ROOM01.*
test_pdus = SITEA.ROOM01.PDU001, SITEA.ROOM02.PDU001
```

```bash
encli.py credential-test --hosts SITEA.ROOM01.* --credential-file creds.txt
encli.py credential-test --hosts @room01 --credential-file creds.txt
encli.py inventory --hosts @test_pdus --csv /tmp/pdu_inventory.csv
```

## Sessions

```bash
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 session login
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 session info
encli.py --user USER --password PASSWORD --insecure session count --host-file hosts.txt --csv /tmp/session_counts.csv
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 session service-set --session-timeout 30 --block-timeout 10
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 session delete-all --oldest 5
encli.py session cache show
encli.py -H 192.0.2.10 session cache clear
encli.py session cache clear --all
```

## Inventory

```bash
encli.py --user USER --password PASSWORD --insecure --parallel 20 inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
encli.py --user USER --password PASSWORD --insecure inventory --host-file hosts.txt --summary-only
encli.py --user USER --password PASSWORD --insecure inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv --csv-only
encli.py --user USER --password PASSWORD --insecure inventory --host-file hosts.txt --skip-cli
```

## SNMP inventory and tests

```bash
encli.py --snmp-community COMMUNITY --parallel 20 snmp-test --host-file hosts.txt --csv /tmp/snmp_test.csv
encli.py --snmp-community COMMUNITY --parallel 20 inventory --host-file hosts.txt --snmp-only --csv /tmp/snmp_inventory.csv
encli.py --snmp-community COMMUNITY --parallel 20 inventory --host-file hosts.txt \\
  --snmp-only --csv /tmp/snmp_inventory.csv --snmp-outlets-csv /tmp/snmp_outlets.csv
encli.py --snmp-community COMMUNITY inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
```

With SNMP configured in the INI, the global community flag can be omitted:

```ini
[snmp]
enabled = true
fallback = true
community = COMMUNITY
version = 2c
timeout = 1.0
retries = 0
```

## Configuration updates

```bash
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config dns \\
  --hostname pdu-a01 --domain-name example.net --primary-dns 192.0.2.53 --secondary-dns 192.0.2.54
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config web --https-enable true --http-enable false --redfish-enable true
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config redfish --enabled true
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config ntp --enabled true --server 192.0.2.53 --server2 192.0.2.54
encli.py --user USER --password PASSWORD --insecure config dns \\
  --hosts 192.0.2.10 192.0.2.11 --hostname pdu-a01 --domain-name example.net --primary-dns 192.0.2.53
```

## Outlet startup state, config, and groups

```bash
encli.py --user USER --password PASSWORD --host 192.0.2.10 poweronstate --list --all
encli.py --user USER --password PASSWORD --host 192.0.2.10 poweronstate --state on --port 1 2
encli.py --user USER --password PASSWORD --host 192.0.2.10 outlet-config --port 1 --name LOAD_A_PSU1
encli.py --user USER --password PASSWORD --host 192.0.2.10 outlet-config --all --poweronstate lastknown
encli.py --user USER --password PASSWORD --host 192.0.2.10 outletgroups list
encli.py --user USER --password PASSWORD --host 192.0.2.10 outletgroups add Group3 --pdu 1 --outlets 2,4,6,8
encli.py --user USER --password PASSWORD --host 192.0.2.10 outletgroups reboot Group3
```

## Credential testing and reports

```bash
encli.py credential-test --host-file hosts.txt --credential-file creds.txt --csv /tmp/pdu_credential_test.csv
encli.py credential-test --hosts 192.0.2.10 192.0.2.11 --users USER OPERATOR --passwords PASSWORD1 PASSWORD2 --method legacy
encli.py --parallel 12 credential-test --host-file hosts.txt --credential-file creds.txt --only-working --csv /tmp/pdu_working_creds.csv
encli.py join-report --inventory-csv /tmp/pdu_inventory.csv --credential-csv /tmp/pdu_credential_test.csv --csv /tmp/pdu_combined_report.csv
```

## Users and logs

```bash
encli.py --user USER --password PASSWORD --host 192.0.2.10 user list
encli.py --user USER --password PASSWORD --host 192.0.2.10 user current
encli.py --user USER --password PASSWORD --host 192.0.2.10 logs review --kind event
encli.py --user USER --password PASSWORD --host 192.0.2.10 logs summarize --kind event
```

## Progress, logs, and summaries

```bash
encli.py --progress-interval 5 --parallel 20 inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
encli.py --no-progress credential-test --host-file hosts.txt --credential-file creds.txt --json
encli.py --summary-file /tmp/pdu-inventory-summary.txt inventory --host-file hosts.txt
encli.py --debug-commands --log-file /tmp/encli-debug.log --user USER --password PASSWORD --host 192.0.2.10 list
```
"""

# Convert the Markdown examples into terminal/man-page style output for CLI help.
# README/EXAMPLES.md keep Markdown; command-line output should not show fences or heading markers.
def _terminalize_examples_text(text: str) -> str:
    out: List[str] = []
    in_block = False
    block_kind = ""
    for raw in str(text or "").splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            if not in_block:
                block_kind = stripped[3:].strip().lower()
                in_block = True
            else:
                in_block = False
                block_kind = ""
                if out and out[-1] != "":
                    out.append("")
            continue
        if not stripped:
            if out and out[-1] != "":
                out.append("")
            continue
        if not in_block and stripped.startswith("#"):
            title = stripped.lstrip("#").strip().upper()
            if out and out[-1] != "":
                out.append("")
            out.append(title)
            continue
        clean = re.sub(r"`([^`]+)`", r"\1", stripped)
        if in_block:
            prefix = "  "
            out.append(prefix + clean)
        else:
            out.append("  " + clean)
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


logger = logging.getLogger("enlogic")
logger.propagate = False
# Install a NullHandler by default so logger.exception() never dumps tracebacks to stderr
# unless the user explicitly asked for a log file. Progress output should not become
# a Python autopsy report just because one rack PDU wandered off the network.
logger.addHandler(logging.NullHandler())

# Trace knobs live globally because the HTTP and SSH helpers need to report what they are doing without passing a suitcase everywhere.
# Defaults stay quiet so normal output does not turn into a terminal firehose with delusions of grandeur.
TRACE_LEVEL = 0
VERBOSE_LEVEL = 0
CLI_TRANSCRIPT = False
LOG_SENSITIVE = False
LOG_HOST_CONTEXT = "unknown"
LOG_JSON = False
# Suppress progress noise for short runs. Progress starts once an estimated/observed run exceeds this threshold.
PROGRESS_MIN_ETA_SECONDS = 5.0
TABLE_NICKNAME_BY_KEY: Dict[str, Tuple[str, str]] = {}

# Decide how much chatter the tool should emit after argparse has separated the real flags from the pocket lint.
# Level 1 is command/response tracing; level 2 is deeper internal output for when firmware starts wearing clown shoes.
def configure_trace(verbose: int = 0, debug_commands: bool = False, debug_deep: bool = False, cli_transcript: bool = False, log_sensitive: bool = False) -> None:
    global TRACE_LEVEL, VERBOSE_LEVEL, CLI_TRANSCRIPT, LOG_SENSITIVE
    VERBOSE_LEVEL = int(verbose or 0)
    TRACE_LEVEL = 2 if debug_deep else (1 if debug_commands else 0)
    CLI_TRANSCRIPT = bool(cli_transcript or debug_deep)
    LOG_SENSITIVE = bool(log_sensitive)

# Set the host value stamped onto every log line so logs stop looking like anonymous ransom notes.
# For multi-host commands this starts as multi-host; per-host details still appear in command messages.
def set_log_host_context(host: Optional[str]) -> None:
    global LOG_HOST_CONTEXT
    LOG_HOST_CONTEXT = str(host or "multi-host").strip() or "multi-host"

# Redact obvious secrets before they hit stderr or the log file, because future-us does not need a credential crime scene.
# Use --log-sensitive only when you intentionally want the full ugly truth in a protected log.
SENSITIVE_CLI_ARGS = {"--password", "-P", "--snmp-community", "--credential", "--password-new", "--confirm-password"}
SENSITIVE_MULTI_ARGS = {"--passwords"}

# Redact argv-style secrets where the sensitive value is the next token rather than key=value.
def _redact_argv_tokens(argv: Iterable[Any]) -> List[str]:
    redacted: List[str] = []
    redact_next = False
    redact_until_next_flag = False
    for raw in argv:
        item = str(raw)
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        if redact_until_next_flag and not item.startswith("-"):
            redacted.append("<redacted>")
            continue
        redact_until_next_flag = False
        if item in SENSITIVE_CLI_ARGS:
            redacted.append(item)
            redact_next = True
            continue
        if item in SENSITIVE_MULTI_ARGS:
            redacted.append(item)
            redact_until_next_flag = True
            continue
        matched_inline = False
        for name in sorted(SENSITIVE_CLI_ARGS | SENSITIVE_MULTI_ARGS, key=len, reverse=True):
            if item.startswith(name + "="):
                redacted.append(name + "=<redacted>")
                matched_inline = True
                break
        if matched_inline:
            continue
        redacted.append(item)
    return redacted

# Redact known CLI subcommands that carry password material as positional arguments.
def _redact_cli_command_text(value: Any) -> str:
    text = str(value)
    if LOG_SENSITIVE:
        return text
    return re.sub(
        r'(?i)(usr\s+options\s+non-interactive\s+(?:add|edit)\s+\S+\s+)\S+(\s+)\S+',
        r'\1<redacted>\2<redacted>',
        text,
    )

# Redact obvious secrets before they hit stderr or the log file.
def _redact_trace_text(value: Any) -> str:
    text = str(value)
    if LOG_SENSITIVE:
        return text
    text = _redact_cli_command_text(text)
    text = re.sub(r'(?i)(--passwords\s+).*?(?=\s--|\s-[A-Za-z]|$)', r'\1<redacted>', text)
    text = re.sub(r'(?i)((?:--password|-P|--snmp-community|--credential|--password-new|--confirm-password)\s+)(?!(?:or|and)\b)[^\s]+', r'\1<redacted>', text)
    text = re.sub(r'(?i)((?:--password|-P|--snmp-community|--credential|--password-new|--confirm-password|--passwords)=)[^\s]+', r'\1<redacted>', text)
    text = re.sub(r'(?i)(password\s*[=:]\s*)[^\s,}]+', r'\1<redacted>', text)
    text = re.sub(r'(?i)(community\s*[=:]\s*)[^\s,}]+', r'\1<redacted>', text)
    text = re.sub(r'(?i)(Authorization\s*[:=]\s*Basic\s+)[A-Za-z0-9+/=]+', r'\1<redacted>', text)
    text = re.sub(r'(?i)(X-Auth-Token\s*[:=]\s*)[^\s,}]+', r'\1<redacted>', text)
    return text

# Represent the vendor web UI max-session state as a first-class error instead of burying
# it under a generic HTTP 426. The firmware uses web-page drama where JSON would have done.
class MaxSessionsError(RuntimeError):
    # Keep the status/body/url/probe result together so progress, tables, and JSON can say something useful.
    def __init__(self, status_code: Optional[int] = None, body: Any = "", url: str = "", confirmed: bool = False, probe_note: str = ""):
        self.status_code = status_code
        self.body = body
        self.url = url
        self.confirmed = bool(confirmed)
        self.probe_note = probe_note
        status = f"HTTP {status_code}" if status_code is not None else "HTTP unknown"
        suffix = "; web UI confirmed" if self.confirmed else "; web UI not confirmed"
        super().__init__(f"max sessions limit hit ({status}{suffix})")

# Convert response bodies into text before matching the firmware's oddly-human login error.
def _response_text_for_match(body: Any) -> str:
    try:
        return json.dumps(body, ensure_ascii=False, default=str) if isinstance(body, (dict, list)) else str(body or "")
    except Exception:
        return str(body or "")

# Detect the actual visible web UI/session-limit wording instead of trusting every odd status code blindly.
def _body_has_max_sessions_text(body: Any) -> bool:
    lowered = _response_text_for_match(body).lower()
    if "session" not in lowered:
        return False
    return "max" in lowered or "limit" in lowered or "too many" in lowered

# Collapse odd login responses into the vendor condition users actually see in the UI.
# HTTP 426 is only treated as confirmed max-sessions when the body or UI probe proves it.
def _is_max_sessions_response(status_code: Optional[int], body: Any, login_endpoint: bool = False) -> bool:
    if _body_has_max_sessions_text(body):
        return True
    if status_code in (429, 503) and _body_has_max_sessions_text(body):
        return True
    return False

# Treat HTTP 426 on the login endpoint as a suspicious status that needs a UI probe.
def _is_possible_max_sessions_status(status_code: Optional[int], login_endpoint: bool = False) -> bool:
    return bool(login_endpoint and status_code == 426)

# Pull status/body from either our explicit max-session error or requests.HTTPError.
def _exception_http_payload(exc: BaseException) -> Tuple[Optional[int], str]:
    if isinstance(exc, MaxSessionsError):
        return exc.status_code, str(exc.body or "")
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    body = getattr(response, "text", "") if response is not None else ""
    return status, body or ""

# Check whether an exception really means the PDU refused login because all sessions are consumed.
def _is_max_sessions_exception(exc: BaseException) -> bool:
    if isinstance(exc, MaxSessionsError):
        return True
    status, body = _exception_http_payload(exc)
    if _is_max_sessions_response(status, body, login_endpoint=True):
        return True
    return "max" in str(exc).lower() and "session" in str(exc).lower()

# Turn requests/urllib3 exception novels into one-line status text for tables and progress.
# The full traceback belongs in an explicit debug log, not wedged between ETA lines like roadkill.
def _short_exception(exc: BaseException, prefix: str = "") -> str:
    text = _redact_trace_text(str(exc)).replace("\n", " ").strip()
    lowered = text.lower()
    if text and not isinstance(exc, (requests.exceptions.RequestException, MaxSessionsError)) and "connectionpool" not in lowered and "max retries exceeded" not in lowered:
        clean_text = text[:240] + ("…" if len(text) > 240 else "")
        return f"{prefix.strip().rstrip(':')}: {clean_text}" if prefix else clean_text
    reason = ""
    http_status, _http_body = _exception_http_payload(exc)
    if _is_max_sessions_exception(exc):
        reason = "max sessions limit hit"
    elif "no route to host" in lowered:
        reason = "no route to host"
    elif "connection refused" in lowered:
        reason = "connection refused"
    elif "name or service not known" in lowered or "temporary failure in name resolution" in lowered:
        reason = "name resolution failed"
    elif "connect timed out" in lowered or "connection timed out" in lowered or "read timed out" in lowered or isinstance(exc, requests.exceptions.Timeout):
        reason = "timeout"
    elif "max retries exceeded" in lowered:
        reason = "max retries exceeded"
    elif isinstance(exc, requests.exceptions.SSLError):
        reason = "ssl error"
    elif isinstance(exc, requests.exceptions.ConnectionError):
        reason = "connection failed"
    elif isinstance(exc, requests.exceptions.HTTPError):
        reason = f"http {http_status}" if http_status else "http error"
    else:
        reason = exc.__class__.__name__

    host = ""
    m = re.search(r"HTTPS?ConnectionPool\(host='([^']+)'", text, re.I)
    if m:
        host = m.group(1)
    path = ""
    m = re.search(r"url:\s*([^\s)]+)", text, re.I)
    if m:
        path = m.group(1)
    elif getattr(getattr(exc, "request", None), "path_url", None):
        path = str(exc.request.path_url)

    bits = []
    if prefix:
        bits.append(prefix.strip().rstrip(":"))
    bits.append(reason)
    if http_status is not None and reason == "max sessions limit hit":
        bits.append(f"http={http_status}")
        if isinstance(exc, MaxSessionsError):
            bits.append("web_ui_confirmed=yes" if exc.confirmed else "web_ui_confirmed=no")
    if host:
        bits.append(f"host={host}")
    if path:
        bits.append(f"path={path}")
    clean = ": ".join([bits[0], "; ".join(bits[1:])]) if prefix else "; ".join(bits)
    return clean[:240] + ("…" if len(clean) > 240 else "")

# Keep progress details short and single-line, because long tracebacks make live output useless.
def _short_progress_detail(detail: Any, max_len: int = 220) -> str:
    text = _redact_trace_text(detail).replace("\n", " ").strip()
    if "Traceback (most recent call last)" in text:
        text = "traceback suppressed; rerun with --debug-commands --log-file PATH for details"
    elif "ConnectionPool(" in text or "Max retries exceeded" in text or "NewConnectionError" in text:
        prefix = ""
        m = re.match(r"^(host=[^ ]+)\s+error=(.*)$", text)
        if m:
            prefix = m.group(1) + " error="
            text = m.group(2)
        cleaned = _short_exception(Exception(text))
        if prefix:
            host_value = prefix.split("=", 1)[1].split()[0]
            cleaned = cleaned.replace(f"; host={host_value}", "")
        text = prefix + cleaned
    text = re.sub(r"\s+", " ", text)
    if len(text) > max_len:
        return text[:max_len - 1] + "…"
    return text

# Build one consistent error object for JSON, tables, summaries, and exit-code decisions.
def make_error(kind: str, message: str, **extra: Any) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "ok": False,
        "error_kind": str(kind or "unknown"),
        "error": str(message or kind or "error"),
        "message": str(message or kind or "error"),
        "retryable": False,
    }
    for key, value in extra.items():
        if value not in (None, ""):
            item[key] = value
    return item

# Classify common exceptions once so every command stops inventing its own error vocabulary.
def classify_exception(exc: BaseException, operation: str = "", **context: Any) -> Dict[str, Any]:
    text = str(exc or "")
    lowered = text.lower()
    http_status, body = _exception_http_payload(exc)
    kind = "internal_error"
    retryable = False
    exit_code = EXIT_INTERNAL
    hint = ""
    if _is_max_sessions_exception(exc):
        kind, exit_code = "max_sessions", EXIT_MAX_SESSIONS
        hint = "Clear or reuse existing sessions before trying again."
    elif any(needle in lowered for needle in ("provide --user", "provide --host", "--host is required", "missing_host", "missing_credentials", "add [auth]")):
        kind, retryable, exit_code = "config_error", False, EXIT_CONFIG
    elif isinstance(exc, requests.exceptions.Timeout) or "timed out" in lowered or "timeout" in lowered:
        kind, retryable, exit_code = "timeout", True, EXIT_NETWORK
    elif "no route to host" in lowered or "network is unreachable" in lowered:
        kind, retryable, exit_code = "no_route", True, EXIT_NETWORK
    elif "connection refused" in lowered:
        kind, retryable, exit_code = "connection_refused", True, EXIT_NETWORK
    elif "name or service not known" in lowered or "temporary failure in name resolution" in lowered:
        kind, retryable, exit_code = "dns_failed", False, EXIT_NETWORK
    elif isinstance(exc, requests.exceptions.SSLError):
        kind, retryable, exit_code = "tls_error", False, EXIT_NETWORK
    elif isinstance(exc, requests.exceptions.ConnectionError):
        kind, retryable, exit_code = "connection_failed", True, EXIT_NETWORK
    elif isinstance(exc, requests.exceptions.HTTPError):
        if http_status in (401, 403):
            kind, retryable, exit_code = "auth_failed", False, EXIT_AUTH
        elif http_status == 426:
            kind, retryable, exit_code = "http_426_unconfirmed", False, EXIT_MAX_SESSIONS
        elif http_status in (502, 503, 504):
            kind, retryable, exit_code = "http_server_error", True, EXIT_NETWORK
        else:
            kind, retryable, exit_code = f"http_{http_status or 'error'}", False, EXIT_FAILED
    message = _short_exception(exc, operation) if operation else _short_exception(exc)
    item = make_error(kind, message, operation=operation, http_status=http_status, body=body[:500] if body else "", exit_code=exit_code, hint=hint, **context)
    item["retryable"] = retryable
    return item

# Build a normalized interrupted result so partial threaded runs can return a useful exit code.
def interrupted_result(operation: str, **context: Any) -> Dict[str, Any]:
    return make_error(
        "interrupted",
        "interrupted by user",
        operation=operation,
        exit_code=EXIT_INTERRUPTED,
        retryable=True,
        **context,
    )

# Return a stable exit code for one normalized result row.
def exit_code_for_result(row: Any, default_failure: int = EXIT_FAILED) -> int:
    return exit_code_for_results([row], default_failure=default_failure)

# Convert a mixed result payload into a normalized one without losing existing fields.
def result_from_exception(exc: BaseException, operation: str, **context: Any) -> Dict[str, Any]:
    return classify_exception(exc, operation, **context)

# Normalize existing result rows enough for summaries and process exit codes.
def normalize_result(row: Any) -> Dict[str, Any]:
    if not isinstance(row, dict):
        return {"ok": bool(row), "error_kind": "unknown" if not row else ""}
    out = dict(row)
    out["ok"] = bool(out.get("ok"))
    if not out["ok"] and not out.get("error_kind"):
        text = str(out.get("error") or out.get("message") or "").lower()
        if "interrupted" in text:
            out["error_kind"] = "interrupted"
        elif "missing_host" in text or "missing_credentials" in text or "provide --user" in text or "add [auth]" in text or "--host is required" in text:
            out["error_kind"] = "config_error"
        elif "max sessions" in text:
            out["error_kind"] = "max_sessions"
        elif "auth" in text or "401" in text or "403" in text:
            out["error_kind"] = "auth_failed"
        elif "no route" in text:
            out["error_kind"] = "no_route"
        elif "refused" in text:
            out["error_kind"] = "connection_refused"
        elif "timeout" in text or "timed out" in text:
            out["error_kind"] = "timeout"
        elif "missing required dependencies" in text or "command not found" in text:
            out["error_kind"] = "dependency_missing"
        else:
            out["error_kind"] = "failed"
    return out

# Return a stable process exit code from normalized result objects.
def exit_code_for_results(results: Iterable[Any], default_failure: int = EXIT_FAILED) -> int:
    rows = [normalize_result(r) for r in (results or [])]
    if not rows:
        return default_failure
    if all(r.get("ok") for r in rows):
        return EXIT_OK
    if any(r.get("ok") for r in rows):
        return EXIT_PARTIAL
    kinds = {str(r.get("error_kind") or "") for r in rows}
    if "interrupted" in kinds:
        return EXIT_INTERRUPTED
    if "dependency_missing" in kinds:
        return EXIT_DEPENDENCY
    if "max_sessions" in kinds or "http_426_unconfirmed" in kinds:
        return EXIT_MAX_SESSIONS
    if "auth_failed" in kinds:
        return EXIT_AUTH
    if "config_error" in kinds:
        return EXIT_CONFIG
    if kinds & {"timeout", "no_route", "connection_refused", "dns_failed", "connection_failed", "tls_error", "http_server_error"}:
        return EXIT_NETWORK
    return default_failure

# Count successes and failures by reason for the final summary tables.
def summarize_results(results: Iterable[Any]) -> Dict[str, Any]:
    rows = [normalize_result(r) for r in (results or [])]
    summary: Dict[str, Any] = {"total": len(rows), "ok": 0, "failed": 0, "by_error_kind": {}}
    for row in rows:
        if row.get("ok"):
            summary["ok"] += 1
        else:
            summary["failed"] += 1
            kind = str(row.get("error_kind") or "failed")
            summary["by_error_kind"][kind] = summary["by_error_kind"].get(kind, 0) + 1
    return summary

# Print a compact end-of-run summary for host/batch operations.
def emit_run_summary(g: Any, title: str, results: Iterable[Any]) -> None:
    summary = summarize_results(results)
    rows = [["total", summary["total"]], ["ok", summary["ok"]], ["failed", summary["failed"]]]
    emit_summary_table(g, title, ["Result", "Count"], rows)
    if summary["by_error_kind"]:
        reason_rows = [[kind, count] for kind, count in sorted(summary["by_error_kind"].items(), key=lambda kv: (-kv[1], kv[0]))]
        emit_summary_table(g, f"{title} failures by reason", ["Reason", "Count"], reason_rows)

# Emit a trace line to stderr and mirror it into --log-file when tracing is enabled.
# This is the nice middle ground between silence and dumping the whole rack into your lap.
def trace_event(label: str, detail: Any = '', level: int = 1) -> None:
    if TRACE_LEVEL < level:
        return
    msg = f"[{('debug-deep' if level >= 2 else 'debug')}] {label}"
    if detail not in ('', None):
        msg += f": {_redact_trace_text(detail)}"
    sys.stderr.write(msg + "\n")
    logger.debug(msg)

# Emit regular progress chatter for humans who want signs of life without a full autopsy report.
# One -v is polite; more -v is the script narrating its little adventure.
def verbose_event(message: str, level: int = 1) -> None:
    if VERBOSE_LEVEL < level:
        return
    sys.stderr.write(f"[verbose] {_redact_trace_text(message)}\n")
    logger.info("verbose: %s", _redact_trace_text(message))

# Format seconds as a compact ETA so progress lines do not look like a spreadsheet fell down the stairs.
# The goal is useful timing, not pretending we are NASA launching a toaster.
def _format_eta(seconds: Optional[float]) -> str:
    if seconds is None or seconds < 0 or seconds == float("inf"):
        return "unknown"
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"

# Track batch progress from worker threads and emit ETA lines without making JSON/table output eat dirt.
# Progress goes to stderr and logs, so stdout stays clean for JSON, CSV, and anything piping output like a responsible adult.
class ProgressReporter:
    # Create a small progress tracker with a max-count and optional quiet mode.
    # It is intentionally boring and thread-safe, because progress code should not become the new boss fight.
    def __init__(self, label: str, total: int, enabled: bool = True, interval: float = 1.0, min_eta: float = PROGRESS_MIN_ETA_SECONDS):
        self.label = label
        self.total = max(0, int(total or 0))
        self.enabled = bool(enabled and self.total > 0)
        self.interval = max(0.0, float(interval or 0.0))
        self.min_eta = max(0.0, float(min_eta or 0.0))
        self.done = 0
        self.ok = 0
        self.failed = 0
        self.started = time.monotonic()
        self.last_emit = 0.0
        self.emitted_any = False
        self._lock = threading.Lock()

    # Mark completed work and print one progress line when enough time has passed or the batch is done.
    # The detail is short on purpose; full debug/transcripts already have their own firehose button.
    def advance(self, ok: Optional[bool] = None, detail: str = "") -> None:
        if not self.enabled:
            return
        with self._lock:
            self.done += 1
            if ok is True:
                self.ok += 1
            elif ok is False:
                self.failed += 1
            now = time.monotonic()
            force = self.done >= self.total
            interval_due = self.interval <= 0 or (now - self.last_emit) >= self.interval
            if force or interval_due:
                self._emit(detail, force=force)

    # Build and emit the actual progress line with percent, rate, and ETA so users see the train moving.
    # Also mirrors to --log-file through logger.info, because logs without progress are tiny mystery novels.
    def _emit(self, detail: str = "", force: bool = False) -> None:
        now = time.monotonic()
        elapsed = max(0.001, now - self.started)
        rate = self.done / elapsed if self.done else 0.0
        remaining = max(0, self.total - self.done)
        eta = (remaining / rate) if rate > 0 else None
        pct = (self.done / self.total * 100.0) if self.total else 100.0
        # Keep quick commands quiet. Start printing only once ETA/elapsed says the run is taking more than a moment.
        should_emit = self.emitted_any
        if eta is not None and eta > self.min_eta:
            should_emit = True
        if elapsed > self.min_eta and remaining > 0:
            should_emit = True
        if force and not self.emitted_any and elapsed <= self.min_eta:
            return
        if not should_emit and not (force and self.emitted_any):
            return

        bits = [f"[progress] {self.label}: {self.done}/{self.total} ({pct:.1f}%)"]
        bits.append(f"ok={self.ok}")
        bits.append(f"failed={self.failed}")
        bits.append(f"elapsed={_format_eta(elapsed)}")
        bits.append(f"eta={_format_eta(eta)}")
        if detail:
            bits.append(_short_progress_detail(detail))
        line = " ".join(bits)
        sys.stderr.write(line + "\n")
        logger.info("progress: %s", line)
        self.last_emit = now
        self.emitted_any = True

# Decide whether live progress should be shown for commands doing repeated work.
# JSON output keeps progress on stderr, but --no-progress gives scripts a guaranteed quiet mode when needed.
def _progress_enabled(args: Any, g: Any, total: int) -> bool:
    if getattr(g, "no_progress", False):
        return False
    return int(total or 0) > 0

# Create a stable short hash for checkpoint names/keys without storing spicy credentials in /tmp.
# Passwords do not belong in resume files; future-us does not need a tiny plaintext shame museum.
def _checkpoint_hash(text: str, size: int = 12) -> str:
    return hashlib.sha256(str(text).encode("utf-8", "ignore")).hexdigest()[:size]

# Build the default checkpoint path using the action and work-unit list.
# /tmp is the default junk drawer, but --checkpoint-dir lets you choose a less chaotic sock drawer.
def _default_checkpoint_path(action: str, units: Iterable[str], checkpoint_dir: Optional[str] = None) -> str:
    unit_text = "\n".join(str(u) for u in units)
    root = os.path.abspath(os.path.expanduser(checkpoint_dir or DEFAULT_CHECKPOINT_DIR))
    safe_action = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(action)).strip("_") or "run"
    return os.path.join(root, f"encli_{safe_action}_{_checkpoint_hash(unit_text)}.resume.json")

# Find the newest checkpoint for an action inside the selected checkpoint directory.
# This powers --resume-latest so humans do not have to spelunk /tmp like raccoons with keyboards.
def _latest_checkpoint_path(action: str, checkpoint_dir: Optional[str] = None) -> Optional[str]:
    root = os.path.abspath(os.path.expanduser(checkpoint_dir or DEFAULT_CHECKPOINT_DIR))
    safe_action = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(action)).strip("_") or "run"
    prefix = f"encli_{safe_action}_"
    try:
        candidates = []
        for name in os.listdir(root):
            if name.startswith(prefix) and name.endswith(".resume.json"):
                path = os.path.join(root, name)
                try:
                    candidates.append((os.path.getmtime(path), path))
                except OSError:
                    continue
        if not candidates:
            return None
        candidates.sort(reverse=True)
        return candidates[0][1]
    except FileNotFoundError:
        return None

# Strip private checkpoint bookkeeping before rows hit normal table/JSON/CSV output.
# Internal crumbs are useful in /tmp, but they do not need to wear a name tag in reports.
def _strip_checkpoint_marks(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_checkpoint_marks(v) for k, v in value.items() if not str(k).startswith("__checkpoint_")}
    if isinstance(value, list):
        return [_strip_checkpoint_marks(v) for v in value]
    return value

# Track completed batch units in a JSON file so Ctrl+C can stop cleanly and resume can skip known-good work.
# On resume it intentionally backs up one completed unit, because logs can lie when a run dies mid-victory-lap.
class CheckpointManager:
    # Prepare checkpoint state and optionally load an existing resume file.
    # The file lives in /tmp by default, which is basically the CLI junk drawer with a nametag.
    def __init__(self, action: str, units: List[str], args: Any, g: Any):
        self.action = action
        self.units = [str(u) for u in units]
        self.enabled = not bool(getattr(g, "no_checkpoint", False)) and bool(self.units)
        self.resume_latest = bool(getattr(g, "resume_latest", False))
        self.resume = bool(getattr(g, "resume", False) or self.resume_latest)
        self.keep = bool(getattr(g, "checkpoint_keep", False))
        self.checkpoint_dir = getattr(g, "checkpoint_dir", None)
        explicit_path = getattr(g, "checkpoint_file", None)
        latest_path = _latest_checkpoint_path(action, self.checkpoint_dir) if self.resume_latest and not explicit_path else None
        self.path = explicit_path or latest_path or _default_checkpoint_path(action, self.units, self.checkpoint_dir)
        self.completed: List[str] = []
        self.records: List[Any] = []
        self._lock = threading.Lock()
        if self.enabled and self.resume:
            self._load_for_resume()
        if self.enabled:
            self._save(status="running")
            verbose_event(f"checkpoint file: {self.path}", level=2)

    # Load an existing checkpoint and back up one completed unit for safer resume behavior.
    # If the file is busted, we warn and start fresh instead of faceplanting before doing useful work.
    def _load_for_resume(self) -> None:
        if not os.path.exists(self.path):
            sys.stderr.write(f"[resume] no checkpoint found at {self.path}; starting fresh\n")
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.completed = [str(x) for x in data.get("completed", [])]
            self.records = list(data.get("records", []))
            if self.completed:
                redo_key = self.completed.pop()
                self.records = [r for r in self.records if not (isinstance(r, dict) and r.get("__checkpoint_key") == redo_key)]
                sys.stderr.write(f"[resume] loaded {self.path}; backing up one unit: {redo_key}\n")
            else:
                sys.stderr.write(f"[resume] loaded {self.path}; no completed units to skip yet\n")
        except Exception as exc:
            sys.stderr.write(f"[resume] could not read checkpoint {self.path}: {exc}; starting fresh\n")
            self.completed = []
            self.records = []

    # Return True when a work unit was already completed in a prior run and should be skipped now.
    # This is the part that saves you from retesting 400 dead-end logins after one angry Ctrl+C.
    def should_skip(self, key: str) -> bool:
        return self.enabled and str(key) in set(self.completed)

    # Hand back previously saved output records for resumed runs.
    # Rows are stripped later so the checkpoint nametag does not leak into normal output.
    def saved_records(self) -> List[Any]:
        return list(self.records) if self.enabled else []

    # Mark one unit complete and atomically write the checkpoint file.
    # Atomic replace keeps the file from becoming JSON confetti if the process gets tackled mid-write.
    def mark_done(self, key: str, record: Any = None) -> None:
        if not self.enabled:
            return
        key = str(key)
        with self._lock:
            if key not in self.completed:
                self.completed.append(key)
            if record is not None:
                if isinstance(record, dict):
                    rec = dict(record)
                    rec["__checkpoint_key"] = key
                else:
                    rec = {"__checkpoint_key": key, "value": record}
                self.records = [r for r in self.records if not (isinstance(r, dict) and r.get("__checkpoint_key") == key)]
                self.records.append(_strip_checkpoint_marks(rec))
                if isinstance(self.records[-1], dict):
                    self.records[-1]["__checkpoint_key"] = key
            self._save(status="running")

    # Save the current checkpoint payload to disk.
    # We include pending count because humans like knowing how much pain remains.
    def _save(self, status: str = "running") -> None:
        if not self.enabled:
            return
        payload = {
            "action": self.action,
            "status": status,
            "checkpoint_file": self.path,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "total_units": len(self.units),
            "completed_units": len(self.completed),
            "pending_units": max(0, len(self.units) - len(set(self.completed))),
            "completed": self.completed,
            "records": self.records,
        }
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    # Finish the checkpoint lifecycle, removing the temp file unless the caller asked to keep it.
    # Completed runs clean up after themselves; interrupted runs keep the breadcrumb trail.
    def finish(self) -> None:
        if not self.enabled:
            return
        self._save(status="complete")
        if not self.keep:
            try:
                os.remove(self.path)
            except FileNotFoundError:
                pass

    # Leave the checkpoint file in place and print the resume command hint after Ctrl+C.
    # Exit code 130 is the polite Unix way of saying “user hit the big red nope button.”
    def abort(self) -> None:
        if not self.enabled:
            return
        self._save(status="interrupted")
        sys.stderr.write(f"\n[interrupted] checkpoint saved: {self.path}\n")
        sys.stderr.write(f"[interrupted] resume with: --resume --checkpoint-file {self.path}\n")
        sys.stderr.write(f"[interrupted] or latest in this dir: --resume-latest --checkpoint-dir {os.path.dirname(os.path.abspath(self.path))}\n")

# Record SSH/CLI transcript text when requested, with passwords scrubbed unless explicitly allowed.
# This is for the weird CLI sessions where seeing the whole conversation beats guessing what the box swallowed.
def cli_transcript_event(direction: str, text: Any) -> None:
    if not CLI_TRANSCRIPT and TRACE_LEVEL < 1:
        return
    cleaned = _redact_trace_text(text).replace('\r', '')
    if not cleaned:
        return
    prefix = f"[cli {direction}]"
    for line in cleaned.splitlines() or [cleaned]:
        sys.stderr.write(f"{prefix} {line}\n")
        logger.debug("%s %s", prefix, line)

# Build one compact debug string so traces stop reading like soup.
def _debug_kv(**items) -> str:
    parts = []
    for key, value in items.items():
        if value is None or value == '':
            continue
        text = str(value).replace("\n", "\\n")
        if len(text) > 160:
            text = text[:157] + "..."
        parts.append(f"{key}={text}")
    return ", ".join(parts)

# Hold shared debug rows in one place so every command can dump useful guts.
class DebugModule:
    # Keep one thread-safe debug bucket here so parallel runs do not step on each other.
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.rows: List[Dict[str, str]] = []
        self._lock = threading.Lock()

    # Add one structured debug row here instead of hand-rolling the same junk everywhere.
    def add(self, step: str, **items) -> None:
        if not self.enabled:
            return
        row = {"step": step, "detail": _debug_kv(**items)}
        with self._lock:
            self.rows.append(row)

    # Hand back a stable copy here so table output does not race the worker threads.
    def snapshot(self) -> List[Dict[str, str]]:
        with self._lock:
            return list(self.rows)

# Add host context to each log record so every line says which PDU it belongs to before the gremlins start tap dancing.
# This avoids forcing every logger call to pass extra={...}, because that way lies tiny repetitive sadness.
class HostContextFilter(logging.Filter):
    # Stamp the active target host on each record so mixed multi-host logs are less cursed.
    def filter(self, record: logging.LogRecord) -> bool:
        record.target_host = LOG_HOST_CONTEXT
        return True

# Render one log record as JSON Lines for audit tools, grep-resistant humans, and future scripts with opinions.
# It keeps one event per line so big debug runs can stream without building a memory bonfire.
class JsonLineFormatter(logging.Formatter):
    # Convert a LogRecord into one JSON object per line, because parsers deserve snacks too.
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "host": getattr(record, "target_host", LOG_HOST_CONTEXT),
            "ts": datetime.fromtimestamp(record.created).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)

# Set up logging once so the rest of the script can write messages without redoing the plumbing.
# Text logs start with host=...; JSON logs use one object per line with a host field front and center.
def setup_logger(log_path: Optional[str], debug: bool, json_log: bool = False) -> None:
    global LOG_JSON
    LOG_JSON = bool(json_log)
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    if not log_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    fh = logging.FileHandler(log_path, mode="a", encoding="utf-8")
    fh.setLevel(logging.DEBUG if debug else logging.INFO)
    fh.addFilter(HostContextFilter())
    if json_log:
        fh.setFormatter(JsonLineFormatter())
    else:
        fh.setFormatter(logging.Formatter("host=%(target_host)s %(asctime)s %(levelname)s %(message)s"))
    if not any(isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", None) == fh.baseFilename for h in logger.handlers):
        logger.addHandler(fh)

# Log the raw command line so future-you can see what actually ran.
def log_cmdline() -> None:
    try:
        logger.info("cmd: %s", " ".join(_redact_argv_tokens(sys.argv)))
    except Exception:
        pass

# Keep PowerAction fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
class PowerAction(str, Enum):
    OFF = "off"
    ON = "on"
    OFF_DELAY = "off_delay"
    ON_DELAY = "on_delay"
    REBOOT = "reboot"
    REBOOT_DELAY = "reboot_delay"

POWSTAT: Dict[str, int] = {
    PowerAction.OFF: 0,
    PowerAction.ON: 1,
    PowerAction.OFF_DELAY: 2,
    PowerAction.ON_DELAY: 3,
    PowerAction.REBOOT: 4,
    PowerAction.REBOOT_DELAY: 5,
}

# Decide whether color output makes sense before the terminal gets sprayed with ANSI junk.
def isatty_color(enabled_flag: bool) -> bool:
    return enabled_flag and sys.stdout.isatty()

# Wrap text in color codes only when that helps instead of making the output uglier.
def colorize(text: str, state: str, enable: bool) -> str:
    if not enable:
        return text
    palette = {"on": f"\033[1;32m{text}\033[0m", "off": f"\033[1;31m{text}\033[0m"}
    return palette.get(state, f"\033[2m{text}\033[0m")

# Convert one outlet number into the split bitmask this vendor API insists on.
def bitmask(port: int, low_max: int = 24) -> Tuple[int, int]:
    if port < 1:
        raise ValueError("Port numbers start at 1.")
    if port <= low_max:
        return (1 << (port - 1), 0)
    return (0, 1 << (port - low_max - 1))

# Take an explicit outlet-power value and flatten it into one consistent answer.
def norm_state(raw: Any, *, allow_resource_state: bool = False) -> Optional[str]:
    s = str(raw).strip().lower()
    s = re.sub(r"[\s_-]+", "", s)
    explicit = {
        "on": "on", "off": "off", "1": "on", "0": "off",
        "true": "on", "false": "off",
        "poweron": "on", "poweroff": "off",
        "poweringon": "on", "poweringoff": "off",
        "close": "on", "closed": "on", "open": "off", "opened": "off",
    }
    if s in explicit:
        return explicit[s]
    if allow_resource_state:
        return {"enabled": "on", "disabled": "off"}.get(s)
    return None

# Parse outlet number out of the payload and return the useful piece.
def parse_outlet_number(obj: dict, uri_hint: Optional[str]) -> Optional[int]:
    for k in ("outlet", "Outlet", "OutletNumber", "Number", "Id", "MemberId"):
        v = obj.get(k)
        if isinstance(v, int):
            return v
        if isinstance(v, str) and v.isdigit():
            return int(v)
    for k in ("Name", "name", "Label", "OutletName", "Description"):
        v = obj.get(k)
        if isinstance(v, str):
            m = re.search(r"(\d+)", v)
            if m:
                return int(m.group(1))
    if uri_hint:
        m = re.search(r"(?:Outlets|OUTLET)[/ ]?(\d+)", uri_hint, flags=re.I)
        if m:
            return int(m.group(1))
    return None

# Parse outlet name out of the payload and return the useful piece.
def parse_outlet_name(obj: dict) -> str:
    for k in ("Label", "OutletName", "Name", "name", "Description"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            txt = v.strip()
            txt = re.sub(r"[,;|]\s*Branch\s+Circuit\s+[A-Za-z0-9_-]+\s*$", "", txt, flags=re.I)
            txt = re.sub(r"\s*[-–—:]\s*Branch\s+Circuit\s+[A-Za-z0-9_-]+\s*$", "", txt, flags=re.I)
            return txt.strip()
    return ""

# Parse outlet state out of the payload and return the useful piece.
def parse_outlet_state(obj: dict) -> Optional[str]:
    # Prefer fields that explicitly describe outlet power or relay position.
    # Redfish Status.State values such as Enabled/Disabled describe resource availability,
    # not whether the outlet is energized. Treating Disabled as OFF made good outlets lie.
    explicit_keys = (
        "PowerState", "OutletState", "OutletStatus", "OutletPowerState",
        "PowerControl", "PowerControlState", "SwitchState", "RelayState",
        "ControlState", "State",
    )
    for k in explicit_keys:
        if k in obj:
            st = norm_state(obj[k])
            if st in {"on", "off"}:
                return st
    status = obj.get("Status")
    if isinstance(status, dict):
        # Only accept literal ON/OFF-style values from Status.State. Do not map
        # resource Enabled/Disabled to power state.
        st = norm_state(status.get("State"))
        if st in {"on", "off"}:
            return st
    return None

# Return the current date and time in the format the export code expects.
def now_date_time() -> Tuple[str, str]:
    dt = datetime.now()
    return dt.date().isoformat(), dt.time().isoformat(timespec="seconds")

# Keep Defaults fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
@dataclass
# Defaults is the little bucket of knobs we use when flags do not override config.
# Keep it boring, because exciting defaults are how outages get their origin story.
class Defaults:
    pduid: int = 1
    insecure: bool = False
    http: bool = False
    low_bank_max: int = 24
    timeout: float = DEFAULT_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    retries: int = DEFAULT_RETRIES
    backoff: float = DEFAULT_BACKOFF
    parallel: int = DEFAULT_PARALLEL

# Keep AppConfig fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
class AppConfig:
    # Set up this object and stash the state its methods are going to reuse.
    def __init__(self, path: Optional[str]):
        self.cfg = configparser.ConfigParser()
        self.cfg.optionxform = str
        main_path = path or DEFAULT_CFG
        candidates: List[str] = []
        if main_path and os.path.exists(main_path):
            candidates.append(main_path)
        loaded_abs = {os.path.abspath(x) for x in candidates}
        if os.path.exists(DEFAULT_HOSTS_CFG) and os.path.abspath(DEFAULT_HOSTS_CFG) not in loaded_abs:
            candidates.append(DEFAULT_HOSTS_CFG)
        self.loaded_paths = self.cfg.read(candidates)

    # Return the hosts map data in one place so callers do not each invent their own lookup path.
    def hosts_map(self) -> Dict[str, str]:
        return dict(self.cfg.items("hosts")) if self.cfg.has_section("hosts") else {}

    # Return configured host groups as selector lists, supporting compact [host_groups] and section-style groups.
    def host_groups_map(self) -> Dict[str, List[str]]:
        groups: Dict[str, List[str]] = {}
        if self.cfg.has_section("host_groups"):
            for name, value in self.cfg.items("host_groups"):
                groups[str(name).strip()] = _split_host_selector_text(value)
        for section in self.cfg.sections():
            lowered = section.lower()
            if not (lowered.startswith("host_group:") or lowered.startswith("host-group:")):
                continue
            group_name = section.split(":", 1)[1].strip()
            values: List[str] = []
            for key, value in self.cfg.items(section):
                if str(key).strip().lower() in {"hosts", "members", "patterns"}:
                    values.extend(_split_host_selector_text(value))
                else:
                    values.append(str(key).strip())
                    values.extend(_split_host_selector_text(value))
            groups[group_name] = [v for v in values if v]
        return groups

    # Return the pduid map data in one place so callers do not each invent their own lookup path.
    def pduid_map(self) -> Dict[str, int]:
        if not self.cfg.has_section("pduid"):
            return {}
        out: Dict[str, int] = {}
        for k, v in self.cfg.items("pduid"):
            key = str(k).strip()
            value = int(v)
            out[key] = value
            out[key.lower()] = value
        return out

    # Do the defaults work here and keep the messy details out of the call site.
    def defaults(self) -> Defaults:
        d = Defaults()
        if self.cfg.has_section("defaults"):
            d.pduid = self.cfg.getint("defaults", "pduid", fallback=d.pduid)
            d.insecure = self.cfg.getboolean("defaults", "insecure", fallback=d.insecure)
            d.http = self.cfg.getboolean("defaults", "http", fallback=d.http)
            d.low_bank_max = self.cfg.getint("defaults", "low_bank_max", fallback=d.low_bank_max)
            d.timeout = self.cfg.getfloat("defaults", "timeout", fallback=d.timeout)
            d.connect_timeout = self.cfg.getfloat("defaults", "connect_timeout", fallback=self.cfg.getfloat("defaults", "timeout", fallback=d.connect_timeout))
            d.read_timeout = self.cfg.getfloat("defaults", "read_timeout", fallback=self.cfg.getfloat("defaults", "timeout", fallback=d.read_timeout))
            d.retries = self.cfg.getint("defaults", "retries", fallback=d.retries)
            d.backoff = self.cfg.getfloat("defaults", "backoff", fallback=d.backoff)
            d.parallel = max(1, self.cfg.getint("defaults", "parallel", fallback=d.parallel))
        return d

    # Grab get auth here and return it without extra nonsense.
    def get_auth(self, user_arg: Optional[str], pw_arg: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        user = user_arg or self.cfg.get("auth", "user", fallback=None)
        pw = pw_arg or self.cfg.get("auth", "password", fallback=None)
        return user, pw

    # Return optional SNMP settings for inventory fallback lookups.
    # SNMP is opt-in because one extra timeout per host turns fleet runs into oatmeal.
    def snmp_settings(self, g=None) -> Dict[str, Any]:
        section = "snmp"
        has_snmp = self.cfg.has_section(section)
        enabled = self.cfg.getboolean(section, "enabled", fallback=True) if has_snmp else True
        fallback = self.cfg.getboolean(section, "fallback", fallback=True) if has_snmp else True
        community = getattr(g, "snmp_community", None) or self.cfg.get(section, "community", fallback="")
        version = getattr(g, "snmp_version", None) or self.cfg.get(section, "version", fallback="2c")
        timeout = getattr(g, "snmp_timeout", None)
        retries = getattr(g, "snmp_retries", None)
        if timeout is None:
            timeout = self.cfg.getfloat(section, "timeout", fallback=1.0) if has_snmp else 1.0
        if retries is None:
            retries = self.cfg.getint(section, "retries", fallback=0) if has_snmp else 0
        return {
            "enabled": bool(enabled),
            "fallback": bool(fallback),
            "community": str(community or "").strip(),
            "version": str(version or "2c").strip(),
            "timeout": max(0.2, float(timeout)),
            "retries": max(0, int(retries)),
            "disabled": bool(getattr(g, "no_snmp", False)) or not bool(enabled),
        }

    # Resolve host label once here so the rest of the file can stop guessing.
    # Inputs can be either the nickname from [hosts] or the mapped IP/hostname value.
    def resolve_host_label(self, host_arg: str) -> Tuple[str, Optional[str]]:
        hmap = self.hosts_map()
        target = str(host_arg or "").strip()
        folded = target.lower()
        for nick, host_value in hmap.items():
            nick_text = str(nick or "").strip()
            host_text = str(host_value or "").strip()
            if nick_text.lower() == folded:
                return (host_text, nick_text)
        for nick, host_value in hmap.items():
            nick_text = str(nick or "").strip()
            host_text = str(host_value or "").strip()
            if host_text.lower() == folded:
                return (host_text, nick_text)
        return (target, None)

CSV_HEADER = ["index","date","time","host","nickname","pdu","outlet","name","state","action","ok"]

# Return the current program name for help text and file naming.
def _prog() -> str:
    return os.path.basename(sys.argv[0] or "encli.py")

# Pick a sane host for help/examples so the output matches what the user actually typed.
def _example_host(preferred: Optional[str] = None) -> str:
    if preferred:
        return preferred
    argv = list(sys.argv[1:])
    for i, tok in enumerate(argv):
        if tok in ("-H", "--host") and i + 1 < len(argv):
            nxt = argv[i + 1].strip()
            if nxt and not nxt.startswith("-"):
                return nxt
        if tok.startswith("--host="):
            nxt = tok.split("=", 1)[1].strip()
            if nxt:
                return nxt
    return "192.0.2.10"

# Format examples with the current host when one was supplied, without smearing private values into generated text.
def _fmt_example(template: str, preferred_host: Optional[str] = None) -> str:
    return template.format(prog=_prog(), host=_example_host(preferred_host))

# Do the CSV work for csv target for append here and keep file output consistent.
def _csv_target_for_append(path: str, expected_header: List[str], mode: str) -> Tuple[str, bool]:
    # Do the new name work here and keep the messy details out of the call site.
    def _new_name(base_path: str) -> str:
        base, ext = os.path.splitext(base_path)
        new_path = f"{base}.new{ext or '.csv'}"
        i = 2
        while os.path.exists(new_path):
            new_path = f"{base}.new{i}{ext or '.csv'}"
            i += 1
        return new_path

    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return path, (mode != "never")

    try:
        with open(path, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            existing = next(reader, [])
        if existing == expected_header:

            if mode == "always":
                return path, True
            return path, False

        sys.stderr.write(f"(!) CSV header mismatch in {path}. Writing to a new file.\n")
        new_path = _new_name(path)
        return new_path, (mode != "never")
    except Exception:
        new_path = _new_name(path)
        return new_path, (mode != "never")

# Do the CSV work for csv write here and keep file output consistent.
def _csv_write(path: str, rows: List[Dict[str, Any]], header_mode: str) -> None:
    try:
        target, write_header = _csv_target_for_append(path, CSV_HEADER, header_mode)
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        with open(target, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=CSV_HEADER)
            if write_header:
                w.writeheader()
            for r in rows:
                row = _row_with_nickname(r)
                w.writerow({k: row.get(k, "") for k in CSV_HEADER})
        logger.info("csv: wrote %d rows -> %s", len(rows), target)
    except Exception as e:
        logger.error("csv: failed to write %s: %s", path, e)

# Keep _session_cache_path fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _session_cache_path() -> str:
    return DEFAULT_SESSION_CACHE

# Handle the session-side cache load work here without chewing through all ten slots.
def _session_cache_load() -> Dict[str, Any]:
    path = _session_cache_path()
    with _SESSION_CACHE_LOCK:
        try:
            with open(path, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except Exception:
            return {}

# Handle the session-side cache save work here without chewing through all ten slots.
def _session_cache_save(data: Dict[str, Any]) -> None:
    path = _session_cache_path()
    with _SESSION_CACHE_LOCK:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp"
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass

# Handle the session-side cache key work here without chewing through all ten slots.
def _session_cache_key(base: str, user: str) -> str:
    return f"{base.rstrip('/')}|{user}"

# Handle the session-side cache get work here without chewing through all ten slots.
def _session_cache_get(base: str, user: str) -> Optional[int]:
    data = _session_cache_load()
    entry = data.get(_session_cache_key(base, user))
    if not isinstance(entry, dict):
        return None
    try:
        return int(entry.get('cookie'))
    except Exception:
        return None

# Handle the session-side cache put work here without chewing through all ten slots.
def _session_cache_put(base: str, user: str, cookie: int) -> None:
    data = _session_cache_load()
    data[_session_cache_key(base, user)] = {
        'cookie': int(cookie),
        'updated_at': datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
    }
    _session_cache_save(data)

# Handle the session-side cache delete work here without chewing through all ten slots.
def _session_cache_delete(base: str, user: str) -> None:
    data = _session_cache_load()
    if data.pop(_session_cache_key(base, user), None) is not None:
        _session_cache_save(data)

# Handle the session-side cache drop if matches work here without chewing through all ten slots.
def _session_cache_drop_if_matches(base: str, user: str, cookie: Optional[int]) -> None:
    if cookie is None:
        return
    cached = _session_cache_get(base, user)
    if cached is not None and int(cached) == int(cookie):
        _session_cache_delete(base, user)



# Parse a cached session key into base/user pieces without exposing the token.
def _session_cache_split_key(key: str) -> Tuple[str, str]:
    text = str(key or "")
    if "|" not in text:
        return text.rstrip("/"), ""
    base, user = text.rsplit("|", 1)
    return base.rstrip("/"), user

# Return the hostname/IP portion of a session cache base URL.
def _session_cache_base_host(base: str) -> str:
    try:
        parsed = urlparse(str(base or ""))
        return (parsed.hostname or str(base or "")).strip()
    except Exception:
        text = str(base or "").strip()
        return re.sub(r"^https?://", "", text).split("/", 1)[0].split(":", 1)[0]

# Return a short, non-secret display value for a cached session token.
def _redact_session_token(cookie: Any) -> str:
    text = str(cookie or "")
    if not text:
        return ""
    if len(text) <= 4:
        return "present"
    return f"…{text[-4:]}"

# Build a readable PDU label for cache tables: nickname plus IP when known, otherwise just host/IP.
def _session_cache_pdu_label(host: str, nickname: str = "") -> str:
    host_text = str(host or "").strip()
    nick_text = str(nickname or "").strip()
    if nick_text and host_text and nick_text.lower() != host_text.lower():
        return f"{nick_text} ({host_text})"
    return nick_text or host_text

# Convert the raw on-disk session cache into safe, displayable rows.
def _session_cache_entries(cfg: Optional[AppConfig] = None) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    data = _session_cache_load()
    for key, entry in sorted(data.items(), key=lambda kv: str(kv[0])):
        if not isinstance(entry, dict):
            continue
        base, user = _session_cache_split_key(str(key))
        host = _session_cache_base_host(base)
        resolved_host, nickname = cfg.resolve_host_label(host) if cfg is not None else (host, None)
        cookie = entry.get("cookie")
        rows.append({
            "ok": True,
            "cache_key": str(key),
            "base": base,
            "scheme": urlparse(base).scheme or "",
            "host": resolved_host or host,
            "nickname": nickname or "",
            "pdu": _session_cache_pdu_label(resolved_host or host, nickname or ""),
            "user": str(user or ""),
            "token": _redact_session_token(cookie),
            "cached": bool(cookie not in (None, "")),
            "updated_at": entry.get("updated_at", ""),
        })
    return rows

# Decide whether one cache entry matches a requested host filter.
def _session_cache_entry_matches_target(entry: Dict[str, Any], targets: List[str], cfg: AppConfig) -> bool:
    if not targets:
        return True
    entry_host = str(entry.get("host") or "").strip().lower()
    entry_nick = str(entry.get("nickname") or "").strip().lower()
    entry_base_host = _session_cache_base_host(str(entry.get("base") or "")).strip().lower()
    for target in targets:
        host, nick = cfg.resolve_host_label(str(target))
        candidates = {str(target).strip().lower(), str(host or "").strip().lower(), str(nick or "").strip().lower()}
        if entry_host in candidates or entry_base_host in candidates or (entry_nick and entry_nick in candidates):
            return True
    return False

# Remove selected cache entries and return both removed and retained display rows.
def _session_cache_clear_entries(cfg: AppConfig, targets: List[str], user_filter: Optional[str] = None, clear_all: bool = False) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    data = _session_cache_load()
    entries = _session_cache_entries(cfg)
    remove_keys = set()
    wanted_user = str(user_filter or "").strip().lower()
    for entry in entries:
        if wanted_user and str(entry.get("user") or "").strip().lower() != wanted_user:
            continue
        if clear_all or _session_cache_entry_matches_target(entry, targets, cfg):
            remove_keys.add(entry.get("cache_key"))
    removed = [entry for entry in entries if entry.get("cache_key") in remove_keys]
    retained = [entry for entry in entries if entry.get("cache_key") not in remove_keys]
    if remove_keys:
        for key in list(remove_keys):
            data.pop(str(key), None)
        _session_cache_save(data)
    return removed, retained

# Build the retry policy once so HTTP behavior is not random.
def _make_retry(retries: int, backoff: float) -> Retry:
    base_kwargs = dict(
        total=retries, connect=retries, read=retries,
        backoff_factor=backoff,
        status_forcelist=(502, 503, 504, 521, 522, 524),
        raise_on_status=False,
    )
    try:
        return Retry(allowed_methods=frozenset({"GET", "POST"}), **base_kwargs)
    except TypeError:
        return Retry(method_whitelist=frozenset({"GET", "POST"}), **base_kwargs)

# Keep PDUClient fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
class PDUClient:
    # Bootstrap the object here so later methods are not rebuilding the same state.
    def __init__(self, base_url: str, insecure: bool, timeout: float, retries: int, backoff: float, debug: bool, connect_timeout: Optional[float] = None, read_timeout: Optional[float] = None):
        self.base = base_url.rstrip("/")
        self.insecure = insecure
        self.timeout = timeout
        self.connect_timeout = max(0.2, float(connect_timeout if connect_timeout is not None else timeout))
        self.read_timeout = max(0.2, float(read_timeout if read_timeout is not None else timeout))
        self.request_timeout = (self.connect_timeout, self.read_timeout)
        self.debug = debug
        self.session = self._build_session(retries, backoff)

    # Build session here so the setup noise stays boxed up.
    def _build_session(self, retries: int, backoff: float) -> Session:
        sess = requests.Session()
        retry = _make_retry(retries, backoff)
        adapter = HTTPAdapter(max_retries=retry, pool_maxsize=8)
        sess.mount("http://", adapter);  sess.mount("https://", adapter)
        return sess

    # Do the dbg work here and keep the messy details out of the call site.
    def _dbg(self, msg: str) -> None:
        if self.debug:
            trace_event("client", msg, level=1)

    # Resolve a cached or fresh session cookie through one path so Redfish callers do not leak Basic-auth sessions.
    def session_cookie(self, user: str, password: str, fresh: bool=False, validate_cached: bool=False) -> int:
        return self.login_cookie(user, password, fresh=fresh, validate_cached=validate_cached)

    # Return token-only Redfish headers by default. Basic auth is opt-in and should stay rare.
    def rf_headers(self, user: str, password: str, cookie: Optional[int]=None, json_content: bool=True, include_basic: bool=False) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        if cookie is not None:
            headers["X-Auth-Token"] = str(cookie)
        elif include_basic:
            basic = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {basic}"
        if json_content:
            headers["Content-Type"] = "application/json"
        return headers

    # Send one raw Redfish request. Callers that have credentials should prefer rf_request_session().
    def rf_request(self, method: str, path_or_abs: str, headers: Optional[Dict[str, str]]=None, payload: Optional[dict]=None) -> requests.Response:
        url = path_or_abs if path_or_abs.startswith(("http://","https://")) else f"{self.base}{path_or_abs}"
        self._dbg(f"HTTP {method.upper()} {url} payload={payload}")
        trace_event("http request", f"{method.upper()} {url} headers={dict(headers or {})} payload={payload}", level=2)
        r = self.session.request(method=method.upper(), url=url, headers=headers, json=payload, verify=not self.insecure, timeout=self.request_timeout)
        trace_event("http response", f"{method.upper()} {url} -> {r.status_code}", level=1)
        trace_event("http body", r.text[:4000], level=2)
        r.raise_for_status()
        return r

    # Send an authenticated Redfish request using the cached token first and one fresh-login retry on auth failure.
    def rf_request_session(self, method: str, path_or_abs: str, user: str, password: str, cookie: Optional[int]=None, payload: Optional[dict]=None, json_content: bool=True, fresh: bool=False) -> Tuple[requests.Response, int, bool]:
        if cookie is None:
            old_cached = None if fresh else _session_cache_get(self.base, user)
            cookie = self.session_cookie(user, password, fresh=fresh, validate_cached=False)
            created = old_cached is None or int(old_cached) != int(cookie)
        else:
            created = False
        headers = self.rf_headers(user, password, cookie, json_content=json_content)
        try:
            return self.rf_request(method, path_or_abs, headers=headers, payload=payload), int(cookie), created
        except requests.HTTPError as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status not in (401, 403):
                raise
            _session_cache_drop_if_matches(self.base, user, cookie)
            fresh_cookie = self.session_cookie(user, password, fresh=True, validate_cached=False)
            headers = self.rf_headers(user, password, fresh_cookie, json_content=json_content)
            return self.rf_request(method, path_or_abs, headers=headers, payload=payload), int(fresh_cookie), True

    # Do the rf get request work here and keep Basic-auth Redfish reads from creating surprise sessions.
    def rf_get(self, path_or_abs: str, auth: Optional[HTTPBasicAuth]) -> dict:
        if isinstance(auth, HTTPBasicAuth):
            user = str(getattr(auth, "username", "") or "")
            password = str(getattr(auth, "password", "") or "")
            r, _, _ = self.rf_request_session("GET", path_or_abs, user, password, json_content=False)
        else:
            url = path_or_abs if path_or_abs.startswith(("http://","https://")) else f"{self.base}{path_or_abs}"
            self._dbg(f"HTTP GET {url}")
            r = self.session.get(url, auth=auth, verify=not self.insecure, timeout=self.request_timeout)
            trace_event("http response", f"GET {url} -> {r.status_code}", level=1)
            trace_event("http body", r.text[:4000], level=2)
            r.raise_for_status()
        try:
            return r.json()
        except Exception as e:
            self._dbg(f"JSON decode failed for {path_or_abs}: {e}; body[:200]={getattr(r, 'text', '')[:200]!r}")
            raise

    # Do the post json request work here and keep raw HTTP chatter out of the callers.
    def post_json(self, path_or_abs: str, payload: dict) -> requests.Response:
        url = path_or_abs if path_or_abs.startswith(("http://","https://")) else f"{self.base}{path_or_abs}"
        self._dbg(f"HTTP POST {url} payload={payload}")
        r = self.session.post(url, json=payload, verify=not self.insecure, timeout=self.request_timeout)
        trace_event("http response", f"POST {url} -> {r.status_code}", level=1)
        trace_event("http body", r.text[:4000], level=2)
        r.raise_for_status()
        return r

    # Handle the session-side rf get cookie work here without chewing through all ten slots.
    def rf_get_cookie(self, path_or_abs: str, user: str, password: str, cookie: int) -> dict:
        r, _, _ = self.rf_request_session("GET", path_or_abs, user, password, cookie=cookie, json_content=False)
        return self.response_data(r)

    # Handle the session-side rf post cookie work here without chewing through all ten slots.
    def rf_post_cookie(self, path_or_abs: str, payload: dict, user: str, password: str, cookie: int) -> requests.Response:
        r, _, _ = self.rf_request_session("POST", path_or_abs, user, password, cookie=cookie, payload=payload, json_content=True)
        return r

    # Handle the session-side rf delete cookie work here without chewing through all ten slots.
    def rf_delete_cookie(self, path_or_abs: str, user: str, password: str, cookie: int) -> requests.Response:
        r, _, _ = self.rf_request_session("DELETE", path_or_abs, user, password, cookie=cookie, json_content=False)
        return r

    # Do the response data request work here and keep raw HTTP chatter out of the callers.
    def response_data(self, response: requests.Response) -> dict:
        try:
            return response.json()
        except Exception:
            return {"raw_text": response.text}

    # Check whether a cached cookie still works, without letting Basic auth fake a pass.
    def validate_cookie(self, user: str, password: str, cookie: int) -> bool:
        url = f"{self.base}{RF_SESSION_SERVICE}"
        headers = {"X-Auth-Token": str(cookie)}
        self._dbg(f"VALIDATE_COOKIE GET {url} token_only")
        trace_event("http request", f"GET {url} token_only", level=2)
        try:
            r = self.session.get(url, headers=headers, verify=not self.insecure, timeout=self.request_timeout)
            trace_event("http response", f"GET {url} -> {r.status_code}", level=1)
            trace_event("http body", r.text[:4000], level=2)
            if 200 <= r.status_code < 300:
                return True
            if r.status_code in (401, 403):
                return False
            self._dbg(f"validate_cookie unexpected status={r.status_code} body[:200]={r.text[:200]!r}")
            return False
        except Exception as exc:
            self._dbg(f"validate_cookie failed: {exc}")
            return False

    # Probe the unauthenticated web UI when login returns a suspicious HTTP 426.
    # The login POST may not include the visible error text, while GET / usually renders the actual web UI message.
    def probe_web_ui_max_sessions(self) -> Dict[str, Any]:
        candidates = ["/", "/index.html", "/login.html"]
        last_note = "web UI probe not attempted"
        for path in candidates:
            url = f"{self.base}{path}"
            try:
                self._dbg(f"HTTP GET {url} max-session probe")
                r = self.session.get(url, verify=not self.insecure, timeout=self.request_timeout)
                trace_event("http response", f"GET {url} max-session-probe -> {r.status_code}", level=1)
                trace_event("http body", r.text[:4000], level=2)
                if _body_has_max_sessions_text(r.text):
                    return {"matched": True, "status_code": r.status_code, "path": path, "note": f"web UI confirmed max sessions via GET {path}", "body": r.text}
                last_note = f"GET {path} returned HTTP {r.status_code} without max-session text"
            except Exception as exc:
                last_note = f"GET {path} probe failed: {_short_exception(exc)}"
                trace_event("max-session probe", last_note, level=1)
        return {"matched": False, "status_code": "", "path": "", "note": last_note, "body": ""}

    # Classify a login response by checking body text first, then confirming HTTP 426 against the web UI.
    def login_max_sessions_status(self, response: requests.Response, url: str) -> Dict[str, Any]:
        status_code = getattr(response, "status_code", None)
        body = getattr(response, "text", "")
        if _body_has_max_sessions_text(body):
            return {"confirmed": True, "possible": True, "status_code": status_code, "note": "login response contained max-session text", "body": body}
        if _is_possible_max_sessions_status(status_code, login_endpoint=True):
            probe = self.probe_web_ui_max_sessions()
            if probe.get("matched"):
                return {"confirmed": True, "possible": True, "status_code": status_code, "note": probe.get("note", "web UI confirmed max sessions"), "body": probe.get("body") or body}
            return {"confirmed": False, "possible": True, "status_code": status_code, "note": probe.get("note", "web UI probe did not confirm max sessions"), "body": body}
        return {"confirmed": False, "possible": False, "status_code": status_code, "note": "", "body": body}

    # Raise the structured max-session error only after the response or UI probe confirms the vendor condition.
    def raise_if_login_max_sessions(self, response: requests.Response, url: str) -> None:
        status = self.login_max_sessions_status(response, url)
        if status.get("confirmed"):
            raise MaxSessionsError(status.get("status_code"), status.get("body", ""), url, confirmed=True, probe_note=str(status.get("note", "")))

    # Handle the session-side login cookie work here without chewing through all ten slots.
    def login_cookie(self, user: str, password: str, fresh: bool=False, validate_cached: bool=True) -> int:
        if not fresh:
            cached = _session_cache_get(self.base, user)
            if cached is not None:
                if not validate_cached:
                    self._dbg(f"reusing cached session cookie={cached} for {self.base} without pre-validation")
                    return int(cached)
                if self.validate_cookie(user, password, cached):
                    self._dbg(f"reusing cached session cookie={cached} for {self.base}")
                    return int(cached)
                self._dbg(f"cached session cookie={cached} for {self.base} is stale; removing cache entry")
                _session_cache_delete(self.base, user)
        url = f"{self.base}{LOGIN}"
        payload = {"username": user, "password": password, "cookie": 0}
        self._dbg(f"HTTP POST {url} payload={payload}")
        r = self.session.post(url, json=payload, verify=not self.insecure, timeout=self.request_timeout)
        trace_event("http response", f"POST {url} -> {r.status_code}", level=1)
        trace_event("http body", r.text[:4000], level=2)
        self.raise_if_login_max_sessions(r, url)
        r.raise_for_status()
        data = r.json()
        if _is_max_sessions_response(r.status_code, data, login_endpoint=True):
            raise MaxSessionsError(r.status_code, data, url, confirmed=True, probe_note="login response JSON contained max-session text")
        if "cookie" not in data:
            raise RuntimeError("Login failed: no cookie in response")
        cookie = int(data["cookie"])
        _session_cache_put(self.base, user, cookie)
        return cookie

    # Do the enable control work here and keep the control flow easy to follow.
    def enable_control(self, cookie: int) -> None:
        self.post_json(CTL_ENABLE, {"cookie":cookie,"enable":1})

    # Apply the set power change here and keep the control path readable.
    def set_power(self, cookie: int, pduid: int, port: int, action: PowerAction, low_max: int) -> dict:
        o1,o2 = bitmask(port, low_max)
        payload = {"cookie":cookie,"outlet1":o1,"outlet2":o2,"pduid":pduid,"powstat":POWSTAT[action]}
        try:
            return self.post_json(CTL_SET, payload).json()
        except json.JSONDecodeError:
            return {"status":"OK"}

    # Normalize Redfish member containers because some firmware returns dicts, some returns lists, and apparently standards are decorative.
    # This keeps list/inventory from face-planting when OutletGroups comes back as a raw array.
    def _collect_members(self, container: Any) -> List[Tuple[dict, Optional[str]]]:
        results: List[Tuple[dict, Optional[str]]] = []
        if isinstance(container, list):
            seq = container
        elif isinstance(container, dict):
            seq = container.get("Members") or container.get("Outlets") or container.get("members") or container.get("outlets") or []
        else:
            seq = []
        if isinstance(seq, list):
            for item in seq:
                if isinstance(item, dict) and ("@odata.id" in item or "href" in item):
                    uri = item.get("@odata.id") or item.get("href"); results.append(({"__link__":True}, uri))
                elif isinstance(item, dict):
                    results.append((item, None))
        return results

    # Parse member obj out of the payload and return the useful piece.
    def _parse_member_obj(self, obj: dict, uri_hint: Optional[str], status: Dict[int,str], names: Dict[int,str]) -> None:
        n = parse_outlet_number(obj, uri_hint)
        if not n:
            self._dbg(f"skip: no outlet number in obj keys={list(obj.keys())} uri_hint={uri_hint}")
            return
        nm = parse_outlet_name(obj); st = parse_outlet_state(obj)
        if nm: names[n] = nm
        if st in {"on","off"}: status[n] = st
        else: status.setdefault(n,"unknown")

    # Fetch maps from the box and smooth over the usual firmware nonsense.
    def fetch_maps(self, pduid: int, auth: HTTPBasicAuth) -> Tuple[Dict[int,str], Dict[int,str]]:
        status: Dict[int,str] = {}; names: Dict[int,str] = {}
        try:
            groups = self.rf_get(RF_GROUPS.format(pduid=pduid), auth)
            if isinstance(groups, list):
                group_list = groups
            elif isinstance(groups, dict):
                group_list = groups.get("groups") or groups.get("Members") or groups.get("members") or []
            else:
                group_list = []
            flat: List[Tuple[dict, Optional[str]]] = []
            if isinstance(group_list, list):
                for g in group_list:
                    if isinstance(g, dict) and "Members" in g: flat.extend(self._collect_members(g))
                    elif isinstance(g, dict): flat.append((g, None))
            for obj, uri in flat:
                if obj.get("__link__"):
                    try: o = self.rf_get(uri, auth); self._parse_member_obj(o, uri, status, names)
                    except Exception as e: self._dbg(f"group member GET {uri} failed: {e}")
                else: self._parse_member_obj(obj, None, status, names)
        except Exception as e: self._dbg(f"groups fetch failed: {e}")
        if not status or len(status)<2:
            try:
                coll = self.rf_get(RF_OUTLETS.format(pduid=pduid)+"?$expand=.", auth)
                members = self._collect_members(coll)
                if not members:
                    coll = self.rf_get(RF_OUTLETS.format(pduid=pduid)+"?$expand=*", auth)
                    members = self._collect_members(coll)
                for obj, uri in members:
                    if obj.get("__link__"):
                        try: o = self.rf_get(uri, auth); self._parse_member_obj(o, uri, status, names)
                        except Exception as e: self._dbg(f"outlet GET {uri} failed: {e}")
                    else: self._parse_member_obj(obj, None, status, names)
            except Exception as e: self._dbg(f"outlets expanded fetch failed: {e}")
        if not status or len(status)<2:
            try:
                coll = self.rf_get(RF_OUTLETS.format(pduid=pduid), auth)
                members = self._collect_members(coll)
                for obj, uri in members:
                    if obj.get("__link__") and uri:
                        try: o = self.rf_get(uri, auth); self._parse_member_obj(o, uri, status, names)
                        except Exception as e: self._dbg(f"outlet GET {uri} failed: {e}")
                    elif isinstance(obj, dict): self._parse_member_obj(obj, None, status, names)
            except Exception as e: self._dbg(f"outlets collection fetch failed: {e}")
        if not status: status = {n:"unknown" for n in range(1,49)}
        return status, names

    # Do the pdu display work here and keep the messy details out of the call site.
    def pdu_display(self, pduid: int, auth: HTTPBasicAuth, override: Optional[str]=None) -> str:
        if override: return override
        try:
            obj = self.rf_get(RF_PDU.format(pduid=pduid), auth)
            return obj.get("Name") or obj.get("Id") or self.base.split("://",1)[-1]
        except Exception as e:
            self._dbg(f"pdu_display failed: {e}");  return self.base.split("://",1)[-1]

# Keep emit_json fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def emit_json(data: dict) -> None:
    print(json.dumps(data, indent=2))

GLOBAL_FLAGS = {
    "-H","--host","-u","--user","-P","--password","-k","--insecure","--secure",
    "-x","--http","--https","-d","--pduid","--timeout","--connect-timeout","--read-timeout","--retries","--backoff",
    "--parallel","--snmp-community","--snmp-version","--snmp-timeout","--snmp-retries","--no-snmp","--no-progress","--progress-interval","--resume","--resume-latest","--checkpoint-file","--checkpoint-dir","--no-checkpoint","--checkpoint-keep","--log-file","--log-json","--config","--low-bank-max","--debug-commands","--debug-deep","--cli-transcript","--log-sensitive","--verbose","-v","--config-help","--with-examples",
}

# Keep the top-level action descriptions in one boring dictionary so help/examples agree.
# Duplicated help text is how CLIs get haunted, and firmware already brought enough ghosts.
ACTION_DESCRIPTIONS: Dict[str, str] = {
    "help": "Show the man-page-style overview or help for one action.",
    "setup": "Create/update the INI config file; use setup hosts to list configured nicknames/groups.",
    "examples": "Print practical copy/paste examples without bloating normal --help.",
    "list": "List all outlets, or one outlet with --port/--outlet/--label.",
    "on": "Turn one, several, or all outlets on; falls back to SSH CLI if web/API control fails.",
    "off": "Turn one, several, or all outlets off; falls back to SSH CLI if web/API control fails.",
    "reboot": "Reboot/cycle one outlet; falls back to SSH CLI if web/API control fails.",
    "on_delay": "Run the outlet on-delay action for one outlet; falls back to SSH CLI if needed.",
    "off_delay": "Run the outlet off-delay action for one outlet; falls back to SSH CLI if needed.",
    "reboot_delay": "Run the outlet reboot-delay action for one outlet; falls back to SSH CLI if needed.",
    "poweronstate": "List or set outlet startup power state over SSH CLI: on, off, or lastknown.",
    "outlet-config": "Set outlet name, startup state, and delay values over SSH CLI.",
    "outletgroups": "List, create, edit, rename, export/import, delete, and control outlet groups over SSH CLI.",
    "multi": "Run one outlet-control action against multiple ports on one PDU.",
    "batch": "Run list/control/poweronstate/outlet-config/outletgroups actions across multiple PDUs.",
    "session": "Inspect and manage Redfish/session-service state.",
    "restart": "Reboot/restart the PDU manager by Redfish, SSH CLI, or auto fallback.",
    "health-check": "Check login, inventory, Redfish, and optional CLI outlet consistency.",
    "inventory": "Show firmware, serial, model, outlet counts, users, and fleet summary; supports --snmp-only.",
    "snmp-test": "Test SNMP reachability/community and show a small inventory probe summary.",
    "config": "Configure network, DNS, web/Redfish, NTP, syslog, link, time, and DST settings.",
    "credential-test": "Test multiple username/password combinations against one or many PDUs.",
    "join-report": "Join inventory and credential-test CSV reports into one host-keyed table/CSV/JSON report.",
    "user": "Manage users, roles, sessions, and password policy through SSH CLI.",
    "logs": "Fetch, review, summarize, and catalog PDU logs.",
}

# Argparse validates only current, canonical top-level actions.
# No deprecated aliases get to squat in the parser like tiny backward-compatibility goblins.
def _all_action_choices() -> List[str]:
    return list(ACTION_DESCRIPTIONS.keys())

# Keep global option descriptions separate from argparse so the main help can read like a tiny man page.
# Argparse is useful, but default argparse top-level help has the charm of a wet cardboard keyboard.
GLOBAL_OPTION_DESCRIPTIONS: List[Tuple[str, str]] = [
    ("-h, --help", "Show top-level help or action help."),
    ("--with-examples", "Add examples to help output when used with --help or the help action."),
    ("-c, --config PATH", f"Config file path; default is {DEFAULT_CFG_DISPLAY} if present."),
    ("-H, --host HOST", "Host/IP or nickname from the [hosts] config section."),
    ("-u, --user USER", "Username; falls back to [auth] user in config."),
    ("-P, --password PASS", "Password; falls back to [auth] password in config."),
    ("-k, --insecure", "Skip TLS certificate verification for HTTPS."),
    ("--secure", "Force TLS certificate verification."),
    ("-x, --http", "Use HTTP instead of HTTPS."),
    ("--https", "Force HTTPS."),
    ("-d, --pduid ID", "Override PDU ID; default usually 1."),
    ("--low-bank-max N", "Outlet bank split point for legacy bitmasks; default usually 24."),
    ("--timeout SEC", "HTTP timeout in seconds; sets connect/read unless split flags are provided."),
    ("--connect-timeout SEC", "HTTP TCP connect timeout in seconds."),
    ("--read-timeout SEC", "HTTP read timeout in seconds."),
    ("--retries N", "HTTP retry count for retryable transport/server failures."),
    ("--backoff FLOAT", "HTTP retry backoff factor."),
    ("--parallel N", "Concurrent workers for batch/multi-host operations; overrides [defaults] parallel."),
    ("--snmp-community NAME", "Optional SNMP community for inventory fallback fields such as serial, MAC, counts, and ratings."),
    ("--snmp-version VER", "SNMP version for inventory fallback; default 2c."),
    ("--snmp-timeout SEC", "SNMP timeout for inventory fallback; default 1.0."),
    ("--snmp-retries N", "SNMP retries for inventory fallback; default 0."),
    ("--no-snmp", "Disable SNMP paths for this run even if [snmp] is configured."),
    ("--no-progress", "Disable live progress/ETA lines for batch-style commands."),
    ("--progress-interval SEC", "Minimum seconds between progress updates after ETA/elapsed exceeds 5 seconds; default 0 means every completed unit after that threshold."),
    ("--resume", "Resume a checkpointed batch-style run, backing up one completed unit."),
    ("--resume-latest", "Resume the newest matching checkpoint for this action."),
    ("--checkpoint-file PATH", "Use a specific checkpoint file instead of the generated path."),
    ("--checkpoint-dir DIR", "Directory for generated/resume-latest checkpoint files; default /tmp."),
    ("--no-checkpoint", "Disable checkpoint writing."),
    ("--checkpoint-keep", "Keep checkpoint file after successful completion."),
    ("--log-file PATH", "Append logs; trace/debug output is mirrored here when enabled."),
    ("--log-json", "Write --log-file entries as JSON Lines instead of text."),
    ("--summary-file PATH", "Write run summary tables to a plain text file."),
    ("--summary-append", "Append summary output instead of replacing the file."),
    ("-v, --verbose", "Increase progress chatter; repeat for more."),
    ("--debug-commands", "Show commands sent plus response/output summaries."),
    ("--debug-deep", "Show deeper request/response and CLI transcript detail."),
    ("--cli-transcript", "Show raw SSH CLI session text where CLI helpers are used."),
    ("--log-sensitive", "Do not redact obvious secrets in trace logs; only for protected test logs."),
    ("--config-help", "Print annotated INI config help and exit."),
    ("--cleanup-session", "Delete the session used by the command on exit."),
    ("--fresh-session", "Force a new login instead of using the session cache."),
    ("--csv-header never|auto|always", "CSV header behavior for commands that export CSV."),
]

# Format a two-column section for man-page-style help without making argparse juggle chainsaws.
# This keeps the first thing people run readable instead of turning --help into a junk drawer.
def _format_help_table(rows: Iterable[Tuple[str, str]], left_width: int = 26) -> str:
    return "\n".join(f"  {left:<{left_width}} {right}" for left, right in rows)

# Return the display metavar for an argparse action without dragging argparse's default blob into terminal help.
def _action_metavar(action: argparse.Action) -> str:
    if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):  # type: ignore[attr-defined]
        return ""
    if action.nargs == 0:
        return ""
    base = action.metavar or action.dest.upper().replace("_", "-")
    if isinstance(base, tuple):
        base = " ".join(str(x) for x in base)
    base = str(base)
    if action.nargs in ("+", "*"):
        return f" {base} [{base} ...]"
    if action.nargs == "?":
        return f" [{base}]"
    return f" {base}"

# Convert one argparse action into a compact man-page-style table row.
def _action_help_row(action: argparse.Action) -> Tuple[str, str]:
    if action.option_strings:
        left = ", ".join(action.option_strings) + _action_metavar(action)
    else:
        left = (action.metavar or action.dest).upper().replace("_", "-")
    return left, str(action.help or "")

# Build an action help page that looks like terminal documentation instead of raw argparse output.
def _action_help_text(action: str, parser: argparse.ArgumentParser, include_examples: bool = False, preferred_host: Optional[str] = None) -> str:
    usage = parser.format_usage().replace("usage:", "", 1).strip()
    positionals: List[Tuple[str, str]] = []
    options: List[Tuple[str, str]] = []
    for item in getattr(parser, "_actions", []):
        if getattr(item, "dest", "") == "help":
            options.append(("-h, --help", "Show this action help and exit."))
            continue
        if getattr(item, "dest", "") == "with_examples":
            options.append(("--with-examples", "Append examples to this action help output."))
            continue
        row = _action_help_row(item)
        if item.option_strings:
            options.append(row)
        else:
            positionals.append(row)
    parts = [
        f"NAME\n  {_prog()} {action} - {ACTION_DESCRIPTIONS.get(action, 'Action help')}",
        f"SYNOPSIS\n  {usage}",
    ]
    if positionals:
        parts.append("ARGUMENTS\n" + _format_help_table(positionals, 34))
    if options:
        parts.append("OPTIONS\n" + _format_help_table(options, 34))
    if include_examples:
        examples = _examples_for(action, preferred_host or _example_host())
        if examples:
            parts.append("EXAMPLES\n" + "\n".join(f"  {ex}" for ex in examples))
    return "\n\n".join(parts)

# Build the top-level help text as a small man page: what it is, how to call it, globals, actions, and where examples live.
# No example avalanche by default; --with-examples opens the copy/paste snack cabinet.
def _main_help_text(include_examples: bool = False) -> str:
    prog = _prog()
    action_rows = [(name, ACTION_DESCRIPTIONS[name]) for name in ACTION_DESCRIPTIONS]
    parts = [
        f"NAME\n  {prog} - Enlogic PDU command-line tool",
        "SYNOPSIS\n"
        f"  {prog} [GLOBALS] ACTION [ACTION OPTIONS]\n"
        f"  {prog} help [ACTION] [--with-examples]\n"
        f"  {prog} examples\n"
        "DESCRIPTION\n"
        "  Manage Enlogic PDU outlet power, inventory, sessions, configuration, users, logs, and health checks.\n"
        "  Put global options before the action. Action-specific options go after the action.",
        "GLOBAL OPTIONS\n" + _format_help_table(GLOBAL_OPTION_DESCRIPTIONS, 36),
        "ACTIONS\n" + _format_help_table(action_rows, 18),
        "OUTPUT\n"
        "  Human tables with a Host column automatically include Nickname next to it.\n"
        "  Nicknames come from [hosts]; unmatched hosts display no nick.\n"
        "  CSV and JSON keep their existing schemas unless a command explicitly documents extra fields.",
        "MORE HELP\n"
        f"  {prog} ACTION --help                  Show help for one action.\n"
        f"  {prog} ACTION --help --with-examples  Show action help plus examples.\n"
        f"  {prog} help --with-examples          Show this overview plus common examples.\n"
        f"  {prog} examples                      Print the full examples collection.\n"
        "  Long-form docs are included in the package.",
    ]
    if include_examples:
        parts.append(_terminalize_examples_text(EXAMPLES_TEXT))
    return "\n\n".join(parts)

# Print one action help page and optionally tack on examples when the user asks for them.
# Help and examples should be roommates, not surgically attached twins.
def _print_action_help(action: str, parser: argparse.ArgumentParser, include_examples: bool = False, preferred_host: Optional[str] = None) -> None:
    print(_action_help_text(action, parser, include_examples=include_examples, preferred_host=preferred_host))

# Implement the explicit help action so users can type 'help list' like a tiny built-in man command.
# This is friendlier than requiring everyone to memorize which flags go before the goblin door.
def run_help(args, global_args, cfg: Optional['AppConfig'] = None) -> int:
    topic = getattr(args, "topic", None)
    include_examples = bool(getattr(args, "with_examples", False) or getattr(global_args, "with_examples", False))
    if not topic:
        print(_main_help_text(include_examples=include_examples))
        return 0
    parser = build_action_parser(topic, raw_argv=[], preferred_host=getattr(global_args, "host", None))
    _print_action_help(topic, parser, include_examples=include_examples, preferred_host=getattr(global_args, "host", None))
    return 0

# Do the examples for work here and keep the messy details out of the call site.
def _examples_for(action: str, preferred_host: Optional[str] = None) -> List[str]:
    host = _example_host(preferred_host)
    if action == "list":
        return [
            _fmt_example("{prog} --user u --password p --insecure --host {host} list", host),
            _fmt_example("{prog} --user u --password p --host {host} list --port 8", host),
            _fmt_example("{prog} --user u --password p --host {host} list --label PSU1", host),
            _fmt_example("{prog} --user u --password p --host {host} list --table-preset webui", host),
        ]
    if action in ("on", "off"):
        return [
            _fmt_example(f"{{prog}} --user u --password p --host {{host}} {action} --port 3 5 7", host),
            _fmt_example(f"{{prog}} --user u --password p --host {{host}} {action} --all", host),
        ]
    if action in ("reboot", "on_delay", "off_delay", "reboot_delay"):
        return [_fmt_example(f"{{prog}} --user u --password p --host {{host}} {action} --port 8", host)]
    if action == "multi":
        return [_fmt_example("{prog} --user u --password p --host {host} multi on --port 3 5 7", host)]
    if action == "batch":
        return [
            _fmt_example("{prog} --user u --password p --insecure batch on --hosts {host} 192.0.2.11 --port 8", host),
            _fmt_example("{prog} --user u --password p --insecure batch list --host-file hosts.txt --all --csv /tmp/pdu.csv", host),
            _fmt_example("{prog} --user u --password p batch outletgroups --hosts {host} 192.0.2.11 --group-action list", host),
        ]
    if action == "session":
        return [
            _fmt_example("{prog} --user u --password p --insecure --host {host} session list", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} session get --session-id 7", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} session delete-all --oldest 5", host),
            _fmt_example("{prog} session cache show", host),
            _fmt_example("{prog} --host {host} session cache clear", host),
        ]
    if action == "restart":
        return [
            _fmt_example("{prog} --user u --password p --insecure --host {host} restart --method redfish", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} restart --method auto", host),
            _fmt_example("{prog} --user u --password p --host {host} restart --method cli", host),
            _fmt_example("{prog} --user u --password p --host {host} restart --method cli --wait-online", host),
            _fmt_example("{prog} --user u --password p restart --method cli --hosts {host} 192.0.2.11", host),
            _fmt_example("{prog} --user u --password p --insecure restart --host-file hosts.txt --method auto", host),
        ]
    if action == "config":
        return [
            _fmt_example("{prog} --user u --password p --insecure --host {host} config dns --hostname pdu-a01 --domain-name example.net --primary-dns 192.0.2.53", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config network --interface eth0 --ip-mode both --ipv4-mode static --ip-address 192.0.2.40 --netmask 255.255.255.0 --gateway 192.0.2.1", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config web --https-enable true --http-enable false --redfish-enable true", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config redfish", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config ntp --enabled true --server 192.0.2.53 --server2 192.0.2.54", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config time --timezone-enum 1002 --date 2026/04/23 --time 13:45:00 --time-source ntp --server 192.0.2.53", host),
            _fmt_example("{prog} --user u --password p --insecure --host {host} config dst --enabled true --s-month 3 --s-week 2 --s-day 1 --e-month 11 --e-week 1 --e-day 1 --offset 60", host),
            _fmt_example("{prog} --user u --password p --insecure config dns --hosts {host} 192.0.2.11 --hostname sample-pdu --domain-name example.net --primary-dns 192.0.2.53", host),
            _fmt_example("{prog} --user u --password p --insecure config dns --csv-input bootstrap_dns.csv", host),
            _fmt_example("{prog} --user u --password p --insecure config time --csv-input bootstrap_time.csv", host),
        ]
    return [_fmt_example("{prog} examples")]

# Keep FriendlyActionParser fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
class FriendlyActionParser(argparse.ArgumentParser):
    # Do the object setup once and keep its shared bits in one place.
    # We own -h/--help so --with-examples works instead of argparse sprinting out the door too early.
    def __init__(self, action: str, raw_argv: List[str], preferred_host: Optional[str] = None):
        super().__init__(prog=f"{_prog()} {action}", add_help=False, allow_abbrev=False, formatter_class=argparse.RawTextHelpFormatter)
        self._action_name = action
        self._raw_argv = raw_argv
        self._preferred_host = preferred_host
        self.add_argument("-h", "--help", action="store_true", help="Show this action help and exit")

    # Print action help and optionally append action-specific examples.
    # This keeps examples behind the velvet rope until someone explicitly asks for the copy/paste buffet.
    def _print_help_page(self, include_examples: bool = False) -> None:
        print(_action_help_text(self._action_name, self, include_examples=include_examples, preferred_host=self._preferred_host))

    # Intercept action-level help before argparse validates required args and rage-quits.
    # Without this, '--help --with-examples' prints help but forgets the examples like a goldfish with sudo.
    def parse_args(self, args=None, namespace=None):
        arg_list = list(self._raw_argv if args is None else args)
        if "--help" in arg_list or "-h" in arg_list:
            self._print_help_page(include_examples="--with-examples" in arg_list)
            self.exit(0)
        return super().parse_args(args, namespace)

    # Do the error work here and keep the messy details out of the call site.
    def error(self, message: str) -> None:
        sys.stderr.write(f"\nError in '{self._action_name}': {message}\n")

        if any(tok in GLOBAL_FLAGS for tok in self._raw_argv):
            sys.stderr.write(
                "\nHint: Global flags must come *before* the action.\n"
                f"Format: {_prog()} [GLOBALS] {self._action_name} [ACTION FLAGS]\n"
                "Common globals: --host, --user, --password, --insecure, --http/--https, --secure\n"
            )

        sys.stderr.write(
            "\nTip: add --help for action help, or --help --with-examples if you want copy/paste examples.\n"
            f"Example help command: {_prog()} {self._action_name} --help --with-examples\n"
        )

        sys.stderr.write("\nHelp for this action:\n")
        self.print_help()
        sys.exit(2)

# Find the requested port by number or label without making the caller do detective work.
def find_port(status: Dict[int,str], names: Dict[int,str], port: Optional[int], label: Optional[str]) -> Optional[int]:
    if port is not None:
        return port if port in status else None
    if label:
        lbl = label.lower()
        exact = [n for n, nm in names.items() if nm.lower()==lbl]
        if exact: return sorted(exact)[0]
        subs = [n for n, nm in names.items() if lbl in nm.lower()]
        if subs: return sorted(subs)[0]
    return None

# Do the maybe warn all unknown work here and keep the messy details out of the call site.
def _maybe_warn_all_unknown(all_unknown: bool) -> None:
    if all_unknown and sys.stdout.isatty():
        sys.stderr.write("(!) No reliable Redfish outlet data parsed. Try --insecure/--http if needed, or --debug-commands to inspect shapes.\n")

# Write the config file carefully so the on-disk result is not a surprise.
def write_config(path: str, user: str, password: str, http: bool, insecure: bool, pduid: Optional[int] = None, low_bank_max: Optional[int] = None, parallel: Optional[int] = None) -> None:
    cfg = configparser.ConfigParser()
    if os.path.exists(path): cfg.read(path)
    if not cfg.has_section("auth"): cfg.add_section("auth")
    if not cfg.has_section("defaults"): cfg.add_section("defaults")
    if not cfg.has_section("snmp"): cfg.add_section("snmp")
    cfg.set("auth","user", user); cfg.set("auth","password", password)
    cfg.set("defaults","http", "true" if http else "false")
    cfg.set("defaults","insecure", "true" if insecure else "false")
    if pduid is not None: cfg.set("defaults","pduid", str(pduid))
    if low_bank_max is not None: cfg.set("defaults","low_bank_max", str(low_bank_max))
    if parallel is None and not cfg.has_option("defaults", "parallel"):
        parallel = DEFAULT_PARALLEL
    if parallel is not None: cfg.set("defaults","parallel", str(max(1, int(parallel))))
    if not cfg.has_option("defaults", "timeout"): cfg.set("defaults", "timeout", str(DEFAULT_TIMEOUT))
    if not cfg.has_option("defaults", "connect_timeout"): cfg.set("defaults", "connect_timeout", str(DEFAULT_CONNECT_TIMEOUT))
    if not cfg.has_option("defaults", "read_timeout"): cfg.set("defaults", "read_timeout", str(DEFAULT_READ_TIMEOUT))
    if not cfg.has_option("defaults", "retries"): cfg.set("defaults", "retries", str(DEFAULT_RETRIES))
    if not cfg.has_option("defaults", "backoff"): cfg.set("defaults", "backoff", str(DEFAULT_BACKOFF))
    if not cfg.has_option("snmp", "enabled"): cfg.set("snmp", "enabled", "true")
    if not cfg.has_option("snmp", "fallback"): cfg.set("snmp", "fallback", "true")
    if not cfg.has_option("snmp", "community"): cfg.set("snmp", "community", "")
    if not cfg.has_option("snmp", "version"): cfg.set("snmp", "version", "2c")
    if not cfg.has_option("snmp", "timeout"): cfg.set("snmp", "timeout", "1.0")
    if not cfg.has_option("snmp", "retries"): cfg.set("snmp", "retries", "0")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f: cfg.write(f)
    try:
        if os.name == "posix": os.chmod(path, 0o600)
    except Exception:
        pass

# Ask a straight yes-or-no question and return a real boolean.
def prompt_bool(prompt: str, default: Optional[bool]) -> bool:
    d = "Y/n" if default is True else "y/N" if default is False else "y/n"
    while True:
        ans = input(f"{prompt} [{d}]: ").strip().lower()
        if not ans and default is not None: return default
        if ans in ("y","yes"): return True
        if ans in ("n","no"): return False
        print("Please answer y or n.")

# Run the setup command path and keep the terminal output sane.
def run_setup(args, setup_args=None, cfg: Optional['AppConfig'] = None) -> int:
    if getattr(setup_args, "setup_action", None) == "hosts":
        return run_hosts(cfg or AppConfig(args.config))
    path = args.config or DEFAULT_CFG
    cur = configparser.ConfigParser()
    if os.path.exists(path): cur.read(path)
    cur_user = cur.get("auth","user", fallback=None)
    cur_pass = cur.get("auth","password", fallback=None)
    cur_http = cur.getboolean("defaults","http", fallback=False)
    cur_insec = cur.getboolean("defaults","insecure", fallback=False)
    user = args.user or cur_user or input(f"Username [{cur_user or ''}]: ") or (cur_user or "")
    if not args.password and not cur_pass: pw = getpass.getpass("Password: ")
    else: pw = args.password or cur_pass or ""
    if args.http is None and args.https is None: http = prompt_bool(f"Use HTTP (not HTTPS)? Current={cur_http}", cur_http)
    else: http = True if args.http else False if args.https else cur_http
    if args.insecure is None and args.secure is None: insecure = prompt_bool(f"Skip TLS verification? Current={cur_insec}", cur_insec)
    else: insecure = True if args.insecure else False if args.secure else cur_insec
    write_config(path, user=user, password=pw, http=http, insecure=insecure)
    print(f"Wrote config: {path}"); print(CONFIG_HELP); logger.info("setup: wrote config %s", path); return 0

# Keep DefaultsBundle fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
@dataclass
# Bundle resolved defaults into one object so call sites do not juggle seven tiny gremlins.
# This keeps config math readable instead of turning into pocket spaghetti.
class DefaultsBundle:
    pduid: int; insecure: bool; http: bool; low_bank_max: int; timeout: float; connect_timeout: float; read_timeout: float; retries: int; backoff: float

# Build client here so the setup noise stays boxed up.
def _build_client(base: str, g, defaults) -> PDUClient:
    return PDUClient(base_url=base,
                     insecure=(g.insecure if g.insecure is not None else defaults.insecure),
                     timeout=(g.timeout if g.timeout is not None else defaults.timeout),
                     connect_timeout=(g.connect_timeout if g.connect_timeout is not None else (g.timeout if g.timeout is not None else defaults.connect_timeout)),
                     read_timeout=(g.read_timeout if g.read_timeout is not None else (g.timeout if g.timeout is not None else defaults.read_timeout)),
                     retries=(g.retries if g.retries is not None else defaults.retries),
                     backoff=(g.backoff if g.backoff is not None else defaults.backoff),
                     debug=bool(getattr(g, 'debug', False)))

# Keep run_hosts fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def run_hosts(cfg: AppConfig) -> int:
    hmap = cfg.hosts_map()
    groups = cfg.host_groups_map()
    if not hmap:
        print("No hosts configured in [hosts].")
    else:
        width = max(len(k) for k in hmap)
        print("[hosts]")
        for k, v in sorted(hmap.items(), key=lambda item: item[0].lower()):
            print(f"{k.ljust(width)} -> {v}")
    if groups:
        print("\n[host_groups]")
        width = max(len(k) for k in groups)
        for name, members in sorted(groups.items(), key=lambda item: item[0].lower()):
            expanded = _dedupe_hosts_by_config([f"@{name}"], cfg)
            preview = ", ".join(expanded[:3]) + (", ..." if len(expanded) > 3 else "")
            print(f"{name.ljust(width)} -> {len(expanded)} host(s): {preview}")
    return 0

# Run the examples command path and keep the terminal output sane.
def run_examples() -> int:
    host = _example_host()
    text = EXAMPLES_TEXT.replace("192.0.2.10", host, 999)
    print(_terminalize_examples_text(text))
    return 0


# Keep _print_examples_for fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _print_examples_for(action: str, preferred_host: Optional[str] = None) -> None:
    ex = _examples_for(action, preferred_host)
    if ex:
        print("\nExamples:")
        for e in ex:
            print(f"  {e}")

# Keep _resolve_runtime fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _resolve_runtime(g, cfg: AppConfig) -> Tuple[str, str, Defaults, str, PDUClient, str, str, HTTPBasicAuth]:
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError("provide --user/--password or add [auth] to config.")
    if not g.host:
        raise RuntimeError("--host is required.")
    host_ip, _ = cfg.resolve_host_label(g.host)
    defaults = cfg.defaults()
    scheme = 'http' if (g.http if g.http is not None else defaults.http) else 'https'
    base = f"{scheme}://{host_ip}"
    client = _build_client(base, g, defaults)
    auth = HTTPBasicAuth(user, pw)
    return host_ip, base, defaults, host_ip, client, user, pw, auth

# Handle the session-side member path work here without chewing through all ten slots.
def _session_member_path(session_id_or_uri: str) -> str:
    value = (session_id_or_uri or '').strip()
    if not value:
        raise ValueError("--session-id is required for this subcommand.")
    if value.startswith('http://') or value.startswith('https://') or value.startswith('/redfish/'):
        return value
    return RF_SESSION_MEMBER.format(session_id=value)

# Handle the session-side info bundle work here without chewing through all ten slots.
def _session_info_bundle(client: PDUClient, user: str, pw: str, cookie: int, expand_members: bool=True) -> dict:
    bundle = {
        "cookie": cookie,
        RF_ROOT: client.rf_get_cookie(RF_ROOT, user, pw, cookie),
        RF_SESSION_SERVICE: client.rf_get_cookie(RF_SESSION_SERVICE, user, pw, cookie),
        RF_SESSIONS: client.rf_get_cookie(RF_SESSIONS, user, pw, cookie),
    }
    if expand_members:
        members = bundle[RF_SESSIONS].get('Members') or []
        member_map = {}
        if isinstance(members, list):
            for item in members:
                if isinstance(item, dict) and item.get('@odata.id'):
                    uri = item['@odata.id']
                    try:
                        member_map[uri] = client.rf_get_cookie(uri, user, pw, cookie)
                    except Exception as exc:
                        member_map[uri] = {"error": str(exc)}
        bundle['members'] = member_map
    return bundle

# Handle the session-side normalize session path work here without chewing through all ten slots.
def _normalize_session_path(path_or_abs: str) -> str:
    value = (path_or_abs or '').strip()
    if not value:
        return ''
    if value.startswith('http://') or value.startswith('https://'):
        m = re.match(r'^https?://[^/]+(.*)$', value)
        value = m.group(1) if m else value
    return value.rstrip('/')

# Handle the session-side member paths work here without chewing through all ten slots.
def _session_member_paths(collection: dict) -> List[str]:
    out: List[str] = []
    members = collection.get('Members') or []
    if not isinstance(members, list):
        return out
    for item in members:
        if isinstance(item, dict):
            uri = item.get('@odata.id') or item.get('href')
            if isinstance(uri, str) and uri.strip():
                out.append(uri.strip())
    return out

# Handle the session-side matches cookie work here without chewing through all ten slots.
def _session_matches_cookie(detail: Optional[dict], member_path: str, cookie: int) -> bool:
    cookie_s = str(cookie)
    norm = _normalize_session_path(member_path)
    if norm.endswith('/' + cookie_s):
        return True
    if not isinstance(detail, dict):
        return False
    for key in ('Id', 'MemberId', 'Name', 'SessionId', 'SessionID', 'Token', 'XAuthToken', 'cookie'):
        value = detail.get(key)
        if value is not None and str(value) == cookie_s:
            return True
    odata = detail.get('@odata.id')
    if isinstance(odata, str) and _normalize_session_path(odata).endswith('/' + cookie_s):
        return True
    return False

# Handle the session-side current session path work here without chewing through all ten slots.
def _resolve_current_session_path(client: PDUClient, user: str, pw: str, cookie: int, collection: Optional[dict]=None) -> Optional[str]:
    direct = RF_SESSION_MEMBER.format(session_id=cookie)
    try:
        detail = client.rf_get_cookie(direct, user, pw, cookie)
        if _session_matches_cookie(detail, direct, cookie):
            return direct
    except Exception:
        pass
    coll = collection
    if coll is None:
        try:
            coll = client.rf_get_cookie(RF_SESSIONS, user, pw, cookie)
        except Exception:
            coll = {}
    for member_path in _session_member_paths(coll if isinstance(coll, dict) else {}):
        if _normalize_session_path(member_path).endswith('/' + str(cookie)):
            return member_path
        try:
            detail = client.rf_get_cookie(member_path, user, pw, cookie)
        except Exception:
            detail = None
        if _session_matches_cookie(detail, member_path, cookie):
            return member_path
    return None

# Handle the session-side cleanup current session work here without chewing through all ten slots.
def _cleanup_current_session(client: PDUClient, user: str, pw: str, cookie: Optional[int]) -> dict:
    if cookie is None:
        return {"attempted": False, "deleted": False, "reason": "no_cookie"}
    try:
        path = _resolve_current_session_path(client, user, pw, cookie) or RF_SESSION_MEMBER.format(session_id=cookie)
        resp = client.rf_delete_cookie(path, user, pw, cookie)
        _session_cache_drop_if_matches(client.base, user, cookie)
        return {"attempted": True, "deleted": True, "path": path, "status_code": resp.status_code}
    except requests.HTTPError as exc:
        status = getattr(exc.response, 'status_code', '?')
        body = getattr(exc.response, 'text', '')
        return {"attempted": True, "deleted": False, "path": locals().get('path', RF_SESSION_MEMBER.format(session_id=cookie)), "status_code": status, "body": body}
    except Exception as exc:
        return {"attempted": True, "deleted": False, "error": str(exc)}

# Keep _print_json_pretty fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _print_json_pretty(data: dict) -> None:
    print(json.dumps(data, indent=2, sort_keys=False))

# Keep _control_error fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _control_error(msg: str, as_json: bool, action_for_examples: Optional[str] = None) -> int:
    err = make_error("config_error", str(msg).replace("Error: ", "", 1), operation=action_for_examples or "control", exit_code=EXIT_CONFIG)
    if as_json:
        emit_json(err)
    else:
        print(msg)
        if action_for_examples:
            _print_examples_for(action_for_examples)
    logger.error("control_error: %s", msg)
    return EXIT_CONFIG

# Keep _load_hosts_from_file fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _load_hosts_from_file(path: str) -> List[str]:
    out: List[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"): continue
            out.append(s)
    return out

# Keep combine_tls_flags fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def combine_tls_flags(insecure: Optional[bool], secure: Optional[bool]) -> Optional[bool]:
    if insecure is True: return True
    if secure is True: return False
    return None

# Resolve combine scheme flags once here so the rest of the file can stop guessing.
def combine_scheme_flags(http: Optional[bool], https: Optional[bool]) -> Optional[bool]:
    if http is True: return True
    if https is True: return False
    return None

# Keep _row_outlet fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _row_outlet(row):
    data = {
        "outlet": "", "name": "", "breaker_name": "", "power_control": "", "on_delay": "",
        "off_delay": "", "current_a": "", "power_w": "", "power_factor": "",
        "state_on_startup": "", "reboot_duration_s": "",
    }
    if isinstance(row, dict):
        for key in data:
            if row.get(key) not in (None, ""):
                data[key] = row.get(key)
        return data
    if isinstance(row, (list, tuple)):
        if len(row) >= 11:
            keys = list(data.keys())
            for idx, key in enumerate(keys):
                data[key] = row[idx]
            return data
        if len(row) >= 5:
            data.update({"outlet": row[0], "name": row[1], "power_control": row[2], "power_w": row[3], "power_factor": row[4]})
            return data
        if len(row) == 4:
            data.update({"outlet": row[0], "name": row[1], "power_control": row[2], "power_w": row[3]})
            return data
        if len(row) == 3:
            data.update({"outlet": row[0], "name": row[1], "power_control": row[2]})
            return data
    data["outlet"] = row
    return data

# Do the row5 work here and keep the messy details out of the call site.
def _row5(row):
    d = _row_outlet(row)
    return d["outlet"], d["name"], d["power_control"], d["power_w"], d["power_factor"]

# Do the coerce number work here and keep the messy details out of the call site.
def _coerce_number(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        m = re.search(r'-?\d+(?:\.\d+)?', s.replace(',', ''))
        if m:
            try:
                return float(m.group(0))
            except Exception:
                return None
    return None

# Do the fmt metric work here and keep the messy details out of the call site.
def _fmt_metric(value, places=2):
    num = _coerce_number(value)
    if num is None:
        return ""
    txt = f"{num:.{places}f}"
    return txt.rstrip('0').rstrip('.') if '.' in txt else txt

# Normalize norm key name so later code gets one predictable value.
def _norm_key_name(name):
    return re.sub(r'[^a-z0-9]', '', str(name).lower())

# Find first scalar by keys without making the caller play detective.
def _find_first_scalar_by_keys(obj, keys):
    wanted = {_norm_key_name(k) for k in keys}
    queue = [obj]
    seen = set()
    while queue:
        cur = queue.pop(0)
        oid = id(cur)
        if oid in seen:
            continue
        seen.add(oid)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if _norm_key_name(k) in wanted and not isinstance(v, (dict, list, tuple)):
                    return v
                if isinstance(v, (dict, list, tuple)):
                    queue.append(v)
        elif isinstance(cur, (list, tuple)):
            queue.extend(x for x in cur if isinstance(x, (dict, list, tuple)))
    return None

# Parse outlet power out of the payload and return the useful piece.
def parse_outlet_power(obj):
    for group in (
        ["ActivePowerWatts", "PowerWatts", "RealPowerWatts", "OutputPowerWatts"],
        ["ActivePower", "RealPower", "OutputPower", "Power"],
        ["Reading", "PowerReading", "PowerValue"],
    ):
        txt = _fmt_metric(_find_first_scalar_by_keys(obj, group), 2)
        if txt:
            return txt
    return ""

# Parse outlet power factor out of the payload and return the useful piece.
def parse_outlet_power_factor(obj):
    txt = _fmt_metric(_find_first_scalar_by_keys(obj, ["PowerFactor", "PF", "Factor"]), 3)
    return txt or ""

# Parse outlet breaker name out of the payload and return the useful piece.
def parse_outlet_breaker_name(obj):
    val = _find_first_scalar_by_keys(obj, ["BreakerName", "Breaker", "BreakerLabel", "CircuitBreaker", "CircuitBreakerName", "BranchCircuit", "BranchCircuitName"])
    if val not in (None, ""):
        return _cell_text(val, 20)
    for k in ("Label", "OutletName", "Name", "name", "Description"):
        raw = obj.get(k)
        if isinstance(raw, str) and raw.strip():
            m = re.search(r"Branch\s+Circuit\s+([A-Za-z0-9_-]+)", raw, flags=re.I)
            if m:
                return f"Branch {m.group(1)}"
    return ""

# Parse outlet on delay out of the payload and return the useful piece.
def parse_outlet_on_delay(obj):
    return _fmt_metric(_find_first_scalar_by_keys(obj, ["OnDelay", "OnDelaySec", "OnDelaySeconds", "PowerOnDelay", "PowerOnDelaySec", "TurnOnDelay"]), 0)

# Parse outlet off delay out of the payload and return the useful piece.
def parse_outlet_off_delay(obj):
    return _fmt_metric(_find_first_scalar_by_keys(obj, ["OffDelay", "OffDelaySec", "OffDelaySeconds", "PowerOffDelay", "PowerOffDelaySec", "TurnOffDelay"]), 0)

# Parse outlet current out of the payload and return the useful piece.
def parse_outlet_current(obj):
    for group in (["CurrentAmps", "OutputCurrentAmps", "ReadingAmps", "LoadCurrentAmps"], ["Current", "OutputCurrent", "CurrentReading", "LoadCurrent"]):
        value = _find_first_scalar_by_keys(obj, group)
        if value in (None, ""):
            continue
        try:
            num = float(value)
        except Exception:
            txt = _fmt_metric(value, 2)
            if txt:
                return txt
            continue
        units = str(_find_first_scalar_by_keys(obj, ["Units", "ReadingUnits", "Unit", "MeasurementUnits"]) or "").strip().lower()
        if units and not any(tok in units for tok in ("amp", "amps", "a")):
            continue
        if not units and abs(num) > 80:
            continue
        txt = _fmt_metric(num, 2)
        if txt:
            return txt
    return ""

# Parse outlet startup state out of the payload and return the useful piece.
def parse_outlet_startup_state(obj):
    val = _find_first_scalar_by_keys(obj, ["PowerOnState", "StateOnStartup", "StartupState", "PowerRestoreState", "RestoreState", "PowerStateOnStartup"])
    return str(val).upper() if val not in (None, "") else ""

# Parse outlet reboot duration out of the payload and return the useful piece.
def parse_outlet_reboot_duration(obj):
    return _fmt_metric(_find_first_scalar_by_keys(obj, ["RebootDelay", "RebootDelaySec", "RebootDelaySeconds", "RebootDuration", "RebootDurationSec", "RebootDurationSeconds"]), 0)

# Do the cell text work here and keep the messy details out of the call site.
def _cell_text(value, max_len=44):
    if value is None:
        txt = ""
    elif isinstance(value, bool):
        txt = "yes" if value else "no"
    elif isinstance(value, float):
        txt = _fmt_metric(value, 3)
    elif isinstance(value, (dict, list)):
        try:
            txt = json.dumps(value, sort_keys=True)
        except Exception:
            txt = str(value)
    else:
        txt = str(value)
    txt = txt.replace('\n', ' ').replace('\r', ' ')
    return txt if len(txt) <= max_len else txt[: max_len - 1] + '…'

# Register host nickname lookups for table output so every Host column can grow a matching Nickname column.
# This keeps IPs and friendly names together instead of making eyeballs do config-file archaeology.
def configure_table_nicknames(cfg: Optional[AppConfig]) -> None:
    global TABLE_NICKNAME_BY_KEY
    lookup: Dict[str, Tuple[str, str]] = {}
    if cfg is not None:
        for nick, host_ip in cfg.hosts_map().items():
            nick_text = str(nick).strip()
            host_text = str(host_ip).strip()
            if not nick_text or not host_text:
                continue
            lookup[nick_text.lower()] = (host_text, nick_text)
            lookup.setdefault(host_text.lower(), (host_text, nick_text))
    TABLE_NICKNAME_BY_KEY = lookup

# Return the printable host/IP and nickname pair for any Host cell.
# Unknown hosts get "no nick" because blank cells are tiny lies with excellent camouflage.
def _host_and_nickname_for_table(value: Any) -> Tuple[str, str]:
    host_text = _cell_text(value)
    lookup = TABLE_NICKNAME_BY_KEY.get(host_text.strip().lower())
    if lookup:
        return lookup
    return host_text, "no nick"

# Return the CSV/JSON nickname value for a host while keeping unknown hosts explicit but not noisy.
def _nickname_for_host_value(value: Any) -> str:
    _host_text, nickname = _host_and_nickname_for_table(value)
    return "" if nickname == "no nick" else nickname

# Add a nickname column to CSV-style headers immediately after host when one is not already present.
def _header_with_nickname(header: List[str]) -> List[str]:
    out = list(header)
    lowered = [str(h).strip().lower() for h in out]
    if "host" in lowered and "nickname" not in lowered:
        out.insert(lowered.index("host") + 1, "nickname")
    return out

# Fill nickname in dict rows from the host value so CSV/JSON output matches the human tables.
def _row_with_nickname(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    if "host" in out and not str(out.get("nickname", "")).strip():
        display_host, nickname = _host_and_nickname_for_table(out.get("host", ""))
        out["host"] = display_host
        out["nickname"] = "" if nickname == "no nick" else nickname
    return out

# Split group/pattern host selector text without making commas and newlines everybody else's problem.
def _split_host_selector_text(value: Any) -> List[str]:
    text = str(value or "")
    cleaned: List[str] = []
    for line in text.replace(",", "\n").splitlines():
        item = line.split("#", 1)[0].strip()
        if not item:
            continue
        cleaned.extend(part.strip() for part in item.split() if part.strip())
    return cleaned

# Return true when a selector is a glob-style host pattern instead of one specific poor doomed box.
def _host_selector_is_pattern(selector: str) -> bool:
    return any(ch in str(selector or "") for ch in "*?[")

# Expand one host selector: normal host, wildcard nickname/IP pattern, or @group from config.
def _expand_host_selector(selector: str, cfg: AppConfig, stack: Optional[List[str]] = None) -> List[str]:
    token = str(selector or "").strip()
    if not token:
        return []
    groups = cfg.host_groups_map()
    folded_groups = {str(name).strip().lower(): name for name in groups}
    stack = list(stack or [])
    if token.startswith("@"):
        group_lookup = token[1:].strip().lower()
        group_name = folded_groups.get(group_lookup)
        if not group_name:
            return [token]
        if group_lookup in stack:
            raise RuntimeError(f"host group loop detected: {' -> '.join(stack + [group_lookup])}")
        out: List[str] = []
        for member in groups.get(group_name, []):
            out.extend(_expand_host_selector(member, cfg, stack + [group_lookup]))
        return out
    if _host_selector_is_pattern(token):
        pattern = token.lower()
        matched: List[str] = []
        for nick, host_value in cfg.hosts_map().items():
            nick_text = str(nick).strip()
            host_text = str(host_value).strip()
            if fnmatch.fnmatchcase(nick_text.lower(), pattern) or fnmatch.fnmatchcase(host_text.lower(), pattern):
                matched.append(nick_text)
        return sorted(dict.fromkeys(matched), key=lambda x: x.lower()) or [token]
    return [token]

# Expand a mixed list of hosts, wildcards, and @groups before de-duping by resolved host.
def _expand_host_selectors(targets: Iterable[str], cfg: AppConfig) -> List[str]:
    expanded: List[str] = []
    for item in targets:
        expanded.extend(_expand_host_selector(str(item), cfg))
    return expanded

# Deduplicate host targets by resolved host/IP, not by whichever alias spelling happened to wander in.
def _dedupe_hosts_by_config(targets: Iterable[str], cfg: AppConfig) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in _expand_host_selectors(targets, cfg):
        host_ip, _alias = cfg.resolve_host_label(str(item))
        key = str(host_ip).strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(str(item).strip())
    return out

# Collect host-ish tokens from the global/action args before selectors explode into a proper target list.
def _collect_requested_hosts(g, args) -> List[str]:
    targets: List[str] = []
    if getattr(g, "host", None):
        targets.append(g.host)
    if getattr(args, "hosts", None):
        targets.extend(args.hosts)
    if getattr(args, "host_file", None):
        targets.extend(_load_hosts_from_file(args.host_file))
    return targets

# Build a small duplicate map for preflight output instead of dumping hundreds of lines like a printer with trauma.
def _host_duplicate_groups(targets: Iterable[str], cfg: AppConfig) -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    for item in _expand_host_selectors(targets, cfg):
        host_ip, _alias = cfg.resolve_host_label(str(item))
        key = str(host_ip).strip().lower()
        groups.setdefault(key, []).append(str(item).strip())
    return {k: list(dict.fromkeys(v)) for k, v in groups.items() if len(dict.fromkeys(v)) > 1}

# Add/fill a Nickname column immediately after Host when a table has host-aware rows.
# This is intentionally renderer-level so every existing table gets the feature without copy/paste nonsense.
def _augment_host_nickname_columns(headers, rows):
    header_list = list(headers)
    lowered = [str(h).strip().lower() for h in header_list]
    if "host" not in lowered:
        return header_list, [list(row) for row in rows]
    host_idx = lowered.index("host")
    has_nick = "nickname" in lowered
    nick_idx = lowered.index("nickname") if has_nick else host_idx + 1
    if not has_nick:
        header_list.insert(nick_idx, "Nickname")
    out_rows = []
    for row in rows:
        row_list = list(row)
        while len(row_list) < len(headers):
            row_list.append("")
        display_host, nickname = _host_and_nickname_for_table(row_list[host_idx] if host_idx < len(row_list) else "")
        row_list[host_idx] = display_host
        if has_nick:
            while len(row_list) <= nick_idx:
                row_list.append("")
            if not str(row_list[nick_idx]).strip() or str(row_list[nick_idx]).strip().lower() == "no nick":
                row_list[nick_idx] = nickname
        else:
            row_list.insert(nick_idx, nickname)
        out_rows.append(row_list)
    return header_list, out_rows

# Render ascii table text once so terminal output and summary files use the same boring, reliable shape.
# If we print one thing and save another, future-us gets to debug a ghost wearing clown shoes.
def _render_ascii_table(title, headers, rows):
    headers, rows = _augment_host_nickname_columns(headers, rows)
    rendered = []
    for row in rows:
        row_cells = [_cell_text(c) for c in row]
        if len(row_cells) < len(headers):
            row_cells.extend([""] * (len(headers) - len(row_cells)))
        rendered.append(row_cells[:len(headers)])
    widths = [len(str(h)) for h in headers]
    for row in rendered:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    lines = [f"\n{title}\n"]
    lines.append(" | ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)))
    lines.append("-+-".join('-' * w for w in widths))
    for row in rendered:
        lines.append(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    lines.append("")
    return "\n".join(lines)

# Render ascii table for the terminal in a form a human can actually read.
# The table text comes from one renderer so saved summaries don't drift into alternate-universe nonsense.
def print_ascii_table(title, headers, rows):
    if not rows:
        return
    print(_render_ascii_table(title, headers, rows))

# Append or write summary tables to a plain text file when --summary-file is set.
# This is for audit/run notes: no ANSI glitter, no JSON confetti, just the useful end-of-run stuff.
def _write_summary_text(g, text: str) -> None:
    path = getattr(g, "summary_file", None) if g is not None else None
    if not path:
        return
    mode = "a" if getattr(g, "summary_append", False) else "w"
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, mode, encoding="utf-8") as fh:
            if mode == "a" and fh.tell() > 0:
                fh.write("\n")
            fh.write(text.rstrip() + "\n")
        setattr(g, "summary_append", True)
        logger.info("summary: wrote %s", path)
    except Exception as exc:
        print(f"Warning: failed to write summary file {path}: {exc}", file=sys.stderr)
        logger.error("summary: failed to write %s: %s", path, exc)

# Print a summary table and optionally save the exact same table to --summary-file.
# One helper means every summary command gets the feature without copy/paste duct tape.
def emit_summary_table(g, title, headers, rows):
    text = _render_ascii_table(title, headers, rows)
    print(text)
    _write_summary_text(g, text)

# Do the merge outlet detail work here and keep the messy details out of the call site.
def _merge_outlet_detail(details, outlet_num, **fields):
    slot = details.setdefault(outlet_num, {})
    for key, value in fields.items():
        if value not in (None, ""):
            slot[key] = value
    return slot

# Build one outlet row tuple value here so the table code gets a clean row shape.
def _outlet_row_tuple(outlet_num, status, names, details):
    detail = details.get(outlet_num, {}) if isinstance(details, dict) else {}
    power_control = detail.get("power_control") or status.get(outlet_num, "unknown")
    name = names.get(outlet_num) or detail.get("name") or f"OUTLET {int(outlet_num)}"
    return (
        outlet_num,
        name,
        detail.get("breaker_name", ""),
        str(power_control).upper(),
        detail.get("on_delay", ""),
        detail.get("off_delay", ""),
        detail.get("current_a", ""),
        detail.get("power_w", ""),
        detail.get("power_factor", ""),
        detail.get("state_on_startup", ""),
        detail.get("reboot_duration_s", ""),
    )

# Keep _json_row_from_table fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _json_row_from_table(rows, action: str):
    date_str, time_str = now_date_time()
    out = []
    for idx, row in enumerate(rows, start=1):
        d = _row_outlet(row)
        out.append({
            "index": idx, "date": date_str, "time": time_str, "outlet": d["outlet"], "name": d["name"],
            "breaker_name": d["breaker_name"], "power_control": d["power_control"], "on_delay": d["on_delay"],
            "off_delay": d["off_delay"], "current_a": d["current_a"], "power_w": d["power_w"],
            "power_factor": d["power_factor"], "state_on_startup": d["state_on_startup"],
            "reboot_duration_s": d["reboot_duration_s"], "action": action,
        })
    return out

# Handle the csv rows from table CSV plumbing without wrecking headers or append mode.
def _csv_rows_from_table(base: str, pdu_label: str, rows, action: str, result_by_port=None):
    host_ip = base.split("://", 1)[1]
    date_str, time_str = now_date_time()
    out = []
    for idx, row in enumerate(rows, start=1):
        d = _row_outlet(row)
        ok_val = None
        if result_by_port and d["outlet"] in result_by_port:
            ok_val = "true" if result_by_port[d["outlet"]] else "false"
        out.append({
            "index": idx, "date": date_str, "time": time_str, "host": host_ip, "pdu": pdu_label,
            "outlet": d["outlet"], "name": d["name"], "breaker_name": d["breaker_name"],
            "power_control": d["power_control"], "on_delay": d["on_delay"], "off_delay": d["off_delay"],
            "current_a": d["current_a"], "power_w": d["power_w"], "power_factor": d["power_factor"],
            "state_on_startup": d["state_on_startup"], "reboot_duration_s": d["reboot_duration_s"],
            "action": action, "ok": ok_val if ok_val is not None else "",
        })
    return out

# Handle the csv rows from batch CSV plumbing without wrecking headers or append mode.
def _csv_rows_from_batch(rows, action: str):
    date_str, time_str = now_date_time()
    out = []
    for idx, row in enumerate(rows, start=1):
        host = row[0] if isinstance(row, (list, tuple)) and row else ""
        d = _row_outlet(row[1:] if isinstance(row, (list, tuple)) else row)
        out.append({
            "index": idx, "date": date_str, "time": time_str, "host": host, "pdu": "",
            "outlet": d["outlet"], "name": d["name"], "breaker_name": d["breaker_name"],
            "power_control": d["power_control"], "on_delay": d["on_delay"], "off_delay": d["off_delay"],
            "current_a": d["current_a"], "power_w": d["power_w"], "power_factor": d["power_factor"],
            "state_on_startup": d["state_on_startup"], "reboot_duration_s": d["reboot_duration_s"],
            "action": action, "ok": "",
        })
    return out

# Do the patched parse member obj work here and keep the messy details out of the call site.
def _patched_parse_member_obj(self, obj, uri_hint, status, names, powers, pfs, details):
    n = parse_outlet_number(obj, uri_hint)
    if not n:
        self._dbg(f"skip: no outlet number in obj keys={list(obj.keys())} uri_hint={uri_hint}")
        return
    nm = parse_outlet_name(obj)
    st = parse_outlet_state(obj)
    pw = parse_outlet_power(obj)
    pf = parse_outlet_power_factor(obj)
    breaker = parse_outlet_breaker_name(obj)
    on_delay = parse_outlet_on_delay(obj)
    off_delay = parse_outlet_off_delay(obj)
    current = parse_outlet_current(obj)
    startup = parse_outlet_startup_state(obj)
    reboot_duration = parse_outlet_reboot_duration(obj)
    if nm:
        names[n] = nm
    if st in {"on", "off"}:
        status[n] = st
    else:
        status.setdefault(n, "unknown")
    if pw:
        powers[n] = pw
    if pf:
        pfs[n] = pf
    _merge_outlet_detail(
        details, n,
        name=nm or names.get(n, ""),
        breaker_name=breaker,
        power_control=(st.upper() if st in {"on", "off"} else status.get(n, "unknown").upper()),
        on_delay=on_delay,
        off_delay=off_delay,
        current_a=current,
        power_w=pw or powers.get(n, ""),
        power_factor=pf or pfs.get(n, ""),
        state_on_startup=startup,
        reboot_duration_s=reboot_duration,
    )

# Decide whether the outlet status map is all shrug emoji and no signal.
def _status_all_unknown(status: Dict[int, str]) -> bool:
    return bool(status) and all(str(v).lower() == "unknown" for v in status.values())

# Persistently enable Redfish using the minimal vendor payload so readback has a chance to work.
# The tool intentionally leaves Redfish enabled; disabling it again would just make the next run suffer for tradition.
def _auto_enable_redfish(client: PDUClient, user: str, pw: str) -> Dict[str, Any]:
    cookie = client.login_cookie(user, pw, fresh=False, validate_cached=False)
    payload = {"cookie": cookie, "redfish_enable": True}
    resp = client.post_json(XHR_HTTP_POST, payload)
    try:
        data = resp.json()
    except Exception:
        data = {"raw_text": resp.text}
    return {"status_code": resp.status_code, "payload": payload, "data": data}

# Keep _patched_fetch_metric_maps fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _patched_fetch_metric_maps(self, pduid: int, auth):
    status = {}
    names = {}
    powers = {}
    pfs = {}
    details = {}

    # Do the process work here and keep the messy details out of the call site.
    def process(obj, uri):
        return _patched_parse_member_obj(self, obj, uri, status, names, powers, pfs, details)

    try:
        groups = self.rf_get(RF_GROUPS.format(pduid=pduid), auth)
        if isinstance(groups, list):
            group_list = groups
        elif isinstance(groups, dict):
            group_list = groups.get("groups") or groups.get("Members") or groups.get("members") or []
        else:
            group_list = []
        flat = []
        if isinstance(group_list, list):
            for g in group_list:
                if isinstance(g, dict) and "Members" in g:
                    flat.extend(self._collect_members(g))
                elif isinstance(g, dict):
                    flat.append((g, None))
        for obj, uri in flat:
            if obj.get("__link__"):
                try:
                    process(self.rf_get(uri, auth), uri)
                except Exception as e:
                    self._dbg(f"group member GET {uri} failed: {e}")
            else:
                process(obj, None)
    except Exception as e:
        self._dbg(f"groups fetch failed: {e}")

    if not status or len(status) < 2:
        for suffix in ("?$expand=.", "?$expand=*", ""):
            try:
                coll = self.rf_get(RF_OUTLETS.format(pduid=pduid) + suffix, auth)
                members = self._collect_members(coll)
                if not members:
                    continue
                for obj, uri in members:
                    if obj.get("__link__") and uri:
                        try:
                            process(self.rf_get(uri, auth), uri)
                        except Exception as e:
                            self._dbg(f"outlet GET {uri} failed: {e}")
                    elif isinstance(obj, dict):
                        process(obj, None)
                if status:
                    break
            except Exception as e:
                self._dbg(f"outlets fetch {suffix or '(plain)'} failed: {e}")

    # Some firmware builds refuse the collection URL entirely but still answer per-outlet GETs.
    if not status or len(status) < 2:
        max_probe = 48
        found_any = False
        consecutive_misses = 0
        for n in range(1, max_probe + 1):
            uri = f"{RF_OUTLETS.format(pduid=pduid)}/OUTLET{n}"
            try:
                obj = self.rf_get(uri, auth)
                process(obj, uri)
                found_any = True
                consecutive_misses = 0
            except Exception as e:
                self._dbg(f"single outlet GET {uri} failed: {e}")
                consecutive_misses += 1
                # Once we've found real outlets, a run of misses usually means we've fallen off the end.
                if found_any and consecutive_misses >= 8:
                    break

    if not status:
        status = {n: "unknown" for n in range(1, 49)}
    for n in status:
        _merge_outlet_detail(details, n, name=names.get(n, f"OUTLET {n}"), power_control=str(status.get(n, "unknown")).upper(), power_w=powers.get(n, ""), power_factor=pfs.get(n, ""))
    self._last_outlet_detail_maps = details
    return status, names, powers, pfs

# Fetch patched fetch maps from the box and smooth over the usual firmware nonsense.
def _patched_fetch_maps(self, pduid: int, auth):
    status, names, _, _ = self.fetch_metric_maps(pduid, auth)
    return status, names

PDUClient.fetch_metric_maps = _patched_fetch_metric_maps
PDUClient.fetch_maps = _patched_fetch_maps

# Keep _resolve_targets fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _resolve_targets(g, args, cfg: AppConfig):
    return _dedupe_hosts_by_config(_collect_requested_hosts(g, args), cfg)

# Resolve runtime for host once here so the rest of the file can stop guessing.
def _resolve_runtime_for_host(target_host, g, cfg: AppConfig):
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError("provide --user/--password or add [auth] to config.")
    host_ip, alias = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    scheme = 'http' if (g.http if g.http is not None else defaults.http) else 'https'
    base = f"{scheme}://{host_ip}"
    client = _build_client(base, g, defaults)
    auth = HTTPBasicAuth(user, pw)
    return {"requested": target_host, "host": host_ip, "alias": alias, "base": base, "client": client, "user": user, "pw": pw, "auth": auth}

# Parse dt any out of the payload and return the useful piece.
def _parse_dt_any(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value))
        except Exception:
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        for candidate in (s, s.replace('Z', '+00:00')):
            try:
                return datetime.fromisoformat(candidate)
            except Exception:
                pass
    return None

# Handle the session-side when work here without chewing through all ten slots.
def _session_when(detail):
    if not isinstance(detail, dict):
        return None
    for key in ("Created", "CreatedTime", "CreatedAt", "StartTime", "LoginTime", "DateTime", "Timestamp"):
        val = _find_first_scalar_by_keys(detail, [key])
        dt = _parse_dt_any(val)
        if dt is not None:
            return dt
    return None

# Handle the session-side member summary work here without chewing through all ten slots.
def _session_member_summary(detail, path, cookie=None):
    sid = str(path).rstrip('/').split('/')[-1]
    user = ''
    name = ''
    state = ''
    created = ''
    if isinstance(detail, dict):
        user = str(_find_first_scalar_by_keys(detail, ["UserName", "User", "Username"]) or '')
        name = str(_find_first_scalar_by_keys(detail, ["Name", "Description", "MemberId"]) or '')
        state_val = _find_first_scalar_by_keys(detail, ["State", "StatusState", "Enabled", "Active"])
        state = str(state_val) if state_val is not None else ''
        dt = _session_when(detail)
        created = dt.isoformat(sep=' ', timespec='seconds') if dt else ''
        sid = str(_find_first_scalar_by_keys(detail, ["Id", "SessionId", "SessionID", "MemberId"]) or sid)
    current = 'yes' if (cookie is not None and _session_matches_cookie(detail, path, cookie)) else ''
    return {"id": sid, "path": path, "user": user, "name": name, "state": state, "created": created, "current": current}

# Handle the session-side sort key work here without chewing through all ten slots.
def _session_sort_key(path, detail):
    dt = _session_when(detail)
    if dt is not None:
        return (0, dt.timestamp(), 0)
    tail = str(path).rstrip('/').split('/')[-1]
    if str(tail).isdigit():
        return (1, int(tail), 0)
    return (2, str(path), 0)

# Handle the session-side expand session members work here without chewing through all ten slots.
def _expand_session_members(client, user, pw, cookie, collection):
    details = {}
    for member_path in _session_member_paths(collection if isinstance(collection, dict) else {}):
        try:
            details[member_path] = client.rf_get_cookie(member_path, user, pw, cookie)
        except Exception as exc:
            details[member_path] = {"error": str(exc)}
    return details

# Read-only session commands use the same cached session cookie path as other Redfish calls.
# Basic-auth Redfish reads are deliberately avoided because some firmware creates a new
# server-side session for each Basic-auth request.
# Handle delete all sessions in one place so the rest of the file stays cleaner.
def _delete_all_sessions(client, user, pw, cookie, include_current=False, oldest=None):
    coll = client.rf_get_cookie(RF_SESSIONS, user, pw, cookie)
    members = _session_member_paths(coll)
    details = _expand_session_members(client, user, pw, cookie, coll)
    current_path = _resolve_current_session_path(client, user, pw, cookie, collection=coll)
    current_norm = _normalize_session_path(current_path or RF_SESSION_MEMBER.format(session_id=cookie))
    eligible = []
    skipped = []
    for member_path in members:
        member_norm = _normalize_session_path(member_path)
        if member_norm == current_norm and not include_current:
            skipped.append({"path": member_path, "deleted": False, "skipped": True, "reason": "current_session"})
            continue
        eligible.append(member_path)
    if oldest is not None:
        try:
            take = max(0, int(oldest))
        except Exception:
            take = 0
        eligible = [path for path in sorted(eligible, key=lambda p: _session_sort_key(p, details.get(p)))[:take]]
    results = list(skipped)
    for member_path in eligible:
        try:
            resp = client.rf_delete_cookie(member_path, user, pw, cookie)
            results.append({"path": member_path, "deleted": True, "status_code": resp.status_code,
                            "summary": _session_member_summary(details.get(member_path), member_path, cookie)})
        except requests.HTTPError as exc:
            results.append({"path": member_path, "deleted": False, "status_code": getattr(exc.response, 'status_code', '?'),
                            "body": getattr(exc.response, 'text', ''), "summary": _session_member_summary(details.get(member_path), member_path, cookie)})
        except Exception as exc:
            results.append({"path": member_path, "deleted": False, "error": str(exc),
                            "summary": _session_member_summary(details.get(member_path), member_path, cookie)})
    deleted = sum(1 for item in results if item.get('deleted'))
    skipped_count = sum(1 for item in results if item.get('skipped'))
    failed = sum(1 for item in results if not item.get('deleted') and not item.get('skipped'))
    remaining = max(0, len(members) - deleted)
    return {"collection": coll, "members": details, "current_session_path": current_path, "include_current": include_current,
            "oldest": oldest, "deleted": deleted, "skipped": skipped_count, "failed": failed,
            "remaining": remaining, "results": results}

# Handle the session-side count summary work here without chewing through all ten slots.
def _session_count_summary(service, collection, warn_at):
    members = _session_member_paths(collection if isinstance(collection, dict) else {})
    active = len(members)
    limit = SESSION_HARD_LIMIT
    warn = warn_at if warn_at is not None else max(1, SESSION_HARD_LIMIT - 2)
    if active >= limit:
        level = 'FULL'
    elif active >= warn:
        level = 'WARN'
    else:
        level = 'OK'
    timeout = ''
    block = ''
    if isinstance(service, dict):
        timeout = _cell_text(_find_first_scalar_by_keys(service, ["SessionTimeout"]))
        block = _cell_text(_find_first_scalar_by_keys(service, ["BlockTimeout"]))
    return {"active": active, "limit": limit, "warn_at": warn, "level": level, "session_timeout": timeout, "block_timeout": block}

# Pick a probe path for each session command so cache reuse doesn't pass a fake health check.
def _session_probe_path(sub, args):
    if sub in ('login', 'root'):
        return RF_ROOT
    if sub in ('service-get', 'service-set', 'count', 'info'):
        return RF_SESSION_SERVICE
    if sub in ('list', 'create', 'delete-all'):
        return RF_SESSIONS
    if sub in ('get', 'delete'):
        return _session_member_path(args.session_id) if getattr(args, 'session_id', None) else RF_SESSIONS
    return RF_SESSION_SERVICE

# Reuse a cached cookie when it still works for the session endpoint we actually care about.
def _session_login_for_subcommand(client, user, pw, sub, args, fresh=False):
    old_cached = None if fresh else _session_cache_get(client.base, user)
    cookie = client.login_cookie(user, pw, fresh=fresh, validate_cached=False)
    created_session = old_cached is None or int(old_cached) != int(cookie)
    probe = _session_probe_path(sub, args)
    if sub == 'login':
        return cookie, created_session
    try:
        client.rf_get_cookie(probe, user, pw, cookie)
        return cookie, created_session
    except requests.HTTPError as exc:
        if getattr(exc.response, 'status_code', None) not in (401, 403):
            raise
        _session_cache_drop_if_matches(client.base, user, cookie)
        cookie = client.login_cookie(user, pw, fresh=True)
        created_session = True
        if probe:
            client.rf_get_cookie(probe, user, pw, cookie)
        return cookie, created_session

# Handle the session-side worker work here without chewing through all ten slots.
def _session_worker(target_host, args, g, cfg: AppConfig):
    rt = _resolve_runtime_for_host(target_host, g, cfg)
    client = rt['client']
    user = rt['user']
    pw = rt['pw']
    cookie = None
    created_session = False
    try:
        sub = args.session_action
        cookie, created_session = _session_login_for_subcommand(client, user, pw, sub, args, fresh=getattr(g, "fresh_session", False))
        payload = {"ok": True, "action": sub, "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "", "base": rt['base'], "cookie": cookie, "created_session": created_session}
        if sub == 'login':
            pass
        elif sub == 'root':
            payload['data'] = client.rf_get_cookie(RF_ROOT, user, pw, cookie)
        elif sub == 'service-get':
            payload['service'] = client.rf_get_cookie(RF_SESSION_SERVICE, user, pw, cookie)
        elif sub == 'service-set':
            body = {}
            if args.session_timeout is not None:
                body['SessionTimeout'] = args.session_timeout
            if args.block_timeout is not None:
                bt = args.block_timeout
                body['BlockTimeout'] = int(bt) if isinstance(bt, str) and bt.isdigit() else bt
            if not body:
                raise ValueError('provide --session-timeout and/or --block-timeout.')
            resp = client.rf_post_cookie(RF_SESSION_SERVICE, body, user, pw, cookie)
            payload.update({"request": body, "status_code": resp.status_code, "data": client.response_data(resp)})
        elif sub == 'list':
            coll = client.rf_get_cookie(RF_SESSIONS, user, pw, cookie)
            payload['collection'] = coll
            payload['members'] = _expand_session_members(client, user, pw, cookie, coll)
        elif sub == 'count':
            service = client.rf_get_cookie(RF_SESSION_SERVICE, user, pw, cookie)
            coll = client.rf_get_cookie(RF_SESSIONS, user, pw, cookie)
            payload['service'] = service
            payload['collection'] = coll
            payload['summary'] = _session_count_summary(service, coll, args.warn_at)
        elif sub == 'get':
            path = _session_member_path(args.session_id)
            data = client.rf_get_cookie(path, user, pw, cookie)
            payload.update({"path": path, "data": data, "member_summary": _session_member_summary(data, path, cookie)})
        elif sub == 'delete':
            path = _session_member_path(args.session_id)
            detail = None
            try:
                detail = client.rf_get_cookie(path, user, pw, cookie)
            except Exception:
                pass
            resp = client.rf_delete_cookie(path, user, pw, cookie)
            summary = _session_member_summary(detail, path, cookie)
            if summary.get("current") == "yes":
                _session_cache_drop_if_matches(client.base, user, cookie)
            payload.update({"path": path, "status_code": resp.status_code, "data": client.response_data(resp), "member_summary": summary})
        elif sub == 'delete-all':
            payload['data'] = _delete_all_sessions(client, user, pw, cookie, include_current=args.include_current, oldest=args.oldest)
        elif sub == 'create':
            body = json.loads(args.payload_json) if args.payload_json else {"UserName": user, "Password": pw}
            resp = client.rf_post_cookie(RF_SESSIONS, body, user, pw, cookie)
            payload.update({"request": body, "status_code": resp.status_code, "data": client.response_data(resp)})
        elif sub == 'info':
            service = client.rf_get_cookie(RF_SESSION_SERVICE, user, pw, cookie)
            coll = client.rf_get_cookie(RF_SESSIONS, user, pw, cookie)
            payload['service'] = service
            payload['collection'] = coll
            payload['members'] = {} if args.no_expand else _expand_session_members(client, user, pw, cookie, coll)
            payload['summary'] = _session_count_summary(service, coll, args.warn_at)
        else:
            raise ValueError(f"unknown session subcommand: {sub}")
        if not g.keep_session and not (sub == 'delete-all' and args.include_current):
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        return payload
    except requests.HTTPError as e:
        payload = {"ok": False, "action": args.session_action, "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "",
                   "base": rt['base'], "error": f"HTTP {getattr(e.response, 'status_code', '?')}", "body": getattr(e.response, 'text', '')}
        if cookie is not None and not g.keep_session:
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        return payload
    except Exception as e:
        payload = {"ok": False, "action": args.session_action, "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "",
                   "base": rt['base'], "error": str(e)}
        if cookie is not None and not g.keep_session:
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        return payload

# Keep restart-wait progress lines from multiple worker threads readable instead of blendered together.
# The lock is deliberately tiny: one stderr write, then free the hostage.
RESTART_WAIT_PRINT_LOCK = threading.Lock()

# Emit live restart wait progress for long service-recovery checks.
# JSON stays clean because progress goes to stderr, not stdout, like a tool with manners.
def _restart_wait_progress(args: Any, g: Any, host: str, phase: str, detail: str, started: float) -> None:
    if getattr(g, "no_progress", False):
        return
    elapsed_raw = time.monotonic() - started
    if elapsed_raw <= PROGRESS_MIN_ETA_SECONDS:
        return
    elapsed = _format_eta(elapsed_raw)
    line = f"[progress] restart-wait: host={host} phase={phase} elapsed={elapsed} {_short_progress_detail(detail, 180)}".rstrip()
    with RESTART_WAIT_PRINT_LOCK:
        sys.stderr.write(line + "\n")
    logger.info("progress: %s", line)

# Probe one TCP service port and return a short status string.
# This lets restart readiness check web/SSH without needing credentials or spawning external tools.
def _restart_probe_tcp_port(host: str, port: int, label: str, timeout: float = 2.0) -> Tuple[bool, str]:
    try:
        with socket.create_connection((str(host), int(port)), timeout=max(0.5, float(timeout or 2.0))):
            return True, f"{label} tcp/{int(port)} ok"
    except Exception as exc:
        return False, f"{label} tcp/{int(port)} {_short_exception(exc)}"

# Probe a restarted host without depending on the whole PDU client stack.
# Auto now means both the web interface port and SSH port must answer before we call the PDU usable again.
def _restart_probe_online(
    host: str,
    mode: str = "auto",
    port: int = 443,
    timeout: float = 2.0,
    web_port: int = 443,
    ssh_port: int = 22,
) -> Tuple[bool, str, str]:
    selected = str(mode or "auto").lower()
    if selected == "auto":
        selected = "services"
    if selected == "ping":
        if not shutil.which("ping"):
            return False, "ping", "ping command not found"
        wait_s = max(1, int(float(timeout or 1.0)))
        try:
            proc = subprocess.run(
                ["ping", "-c", "1", "-W", str(wait_s), str(host)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=wait_s + 1.0,
                check=False,
            )
            return proc.returncode == 0, "ping", "ping ok" if proc.returncode == 0 else "ping failed"
        except subprocess.TimeoutExpired:
            return False, "ping", "ping timeout"
        except Exception as exc:
            return False, "ping", _short_exception(exc)
    if selected == "tcp":
        ok, detail = _restart_probe_tcp_port(host, int(port), "tcp", timeout=timeout)
        return ok, "tcp", detail
    if selected == "web":
        ok, detail = _restart_probe_tcp_port(host, int(web_port), "web", timeout=timeout)
        return ok, "web", detail
    if selected == "ssh":
        ok, detail = _restart_probe_tcp_port(host, int(ssh_port), "ssh", timeout=timeout)
        return ok, "ssh", detail
    if selected == "services":
        web_ok, web_detail = _restart_probe_tcp_port(host, int(web_port), "web", timeout=timeout)
        ssh_ok, ssh_detail = _restart_probe_tcp_port(host, int(ssh_port), "ssh", timeout=timeout)
        return bool(web_ok and ssh_ok), "services", f"{web_detail}; {ssh_detail}"
    return False, selected, f"unknown wait mode: {mode}"

# Wait for the manager reboot to behave like a reboot: optionally disappear, then become usable again.
# Usable defaults to web+SSH readiness, because a pingable PDU with dead services is just a smug paperweight.
def _wait_for_restart_online(host: str, args, g) -> Dict[str, Any]:
    mode = str(getattr(args, "wait_mode", "auto") or "auto").lower()
    port = int(getattr(args, "wait_port", 443) or 443)
    web_port = int(getattr(args, "wait_web_port", 443) or 443)
    ssh_port = int(getattr(args, "wait_ssh_port", 22) or 22)
    interval = max(1.0, float(getattr(args, "wait_interval", 5.0) or 5.0))
    timeout = max(1.0, float(getattr(args, "wait_timeout", 300.0) or 300.0))
    drop_timeout = max(0.0, float(getattr(args, "wait_drop_timeout", 60.0) or 0.0))
    probe_timeout = min(interval, max(1.0, float(getattr(g, "timeout", None) or 2.0)))
    started = time.monotonic()
    selected_mode = "services" if mode == "auto" else mode
    drop_seen = False
    last_detail = "not checked"

    _restart_wait_progress(args, g, host, "start", f"mode={selected_mode} waiting for drop then recovery", started)

    drop_deadline = started + drop_timeout
    while drop_timeout > 0 and time.monotonic() < drop_deadline:
        ok, used_mode, detail = _restart_probe_online(host, mode=mode, port=port, timeout=probe_timeout, web_port=web_port, ssh_port=ssh_port)
        selected_mode = used_mode
        last_detail = detail
        if not ok:
            drop_seen = True
            _restart_wait_progress(args, g, host, "drop-detected", detail, started)
            break
        _restart_wait_progress(args, g, host, "waiting-drop", detail, started)
        time.sleep(interval)

    if not drop_seen and drop_timeout > 0:
        elapsed = round(time.monotonic() - started, 1)
        ok, used_mode, detail = _restart_probe_online(host, mode=mode, port=port, timeout=probe_timeout, web_port=web_port, ssh_port=ssh_port)
        selected_mode = used_mode
        status = "online_never_dropped" if ok else "not_reachable_after_drop_window"
        _restart_wait_progress(args, g, host, status, detail if ok else last_detail, started)
        return {
            "ok": bool(ok),
            "status": status,
            "mode": selected_mode,
            "port": port if selected_mode == "tcp" else "",
            "web_port": web_port if selected_mode in {"web", "services"} else "",
            "ssh_port": ssh_port if selected_mode in {"ssh", "services"} else "",
            "drop_seen": False,
            "elapsed_seconds": elapsed,
            "detail": detail if ok else last_detail,
        }

    online_deadline = time.monotonic() + timeout
    while time.monotonic() < online_deadline:
        ok, used_mode, detail = _restart_probe_online(host, mode=mode, port=port, timeout=probe_timeout, web_port=web_port, ssh_port=ssh_port)
        selected_mode = used_mode
        last_detail = detail
        if ok:
            elapsed = round(time.monotonic() - started, 1)
            _restart_wait_progress(args, g, host, "online", detail, started)
            return {
                "ok": True,
                "status": "online",
                "mode": selected_mode,
                "port": port if selected_mode == "tcp" else "",
                "web_port": web_port if selected_mode in {"web", "services"} else "",
                "ssh_port": ssh_port if selected_mode in {"ssh", "services"} else "",
                "drop_seen": bool(drop_seen),
                "elapsed_seconds": elapsed,
                "detail": detail,
            }
        _restart_wait_progress(args, g, host, "waiting-online", detail, started)
        time.sleep(interval)

    elapsed = round(time.monotonic() - started, 1)
    _restart_wait_progress(args, g, host, "timeout", last_detail, started)
    return {
        "ok": False,
        "status": "timeout_waiting_online",
        "mode": selected_mode,
        "port": port if selected_mode == "tcp" else "",
        "web_port": web_port if selected_mode in {"web", "services"} else "",
        "ssh_port": ssh_port if selected_mode in {"ssh", "services"} else "",
        "drop_seen": bool(drop_seen),
        "elapsed_seconds": elapsed,
        "detail": last_detail,
    }

# Attach optional post-restart online wait details to the payload in one boring, reusable place.
def _attach_restart_wait(payload: Dict[str, Any], args, g) -> Dict[str, Any]:
    if not payload.get("ok") or not bool(getattr(args, "wait_online", False)):
        return payload
    host = payload.get("host") or payload.get("requested_host")
    if not host:
        payload["wait"] = {"ok": False, "status": "missing_host", "detail": "no host available for wait check"}
        return payload
    payload["wait"] = _wait_for_restart_online(str(host), args, g)
    return payload

# Run one restart worker and package the result cleanly for the caller.
# Redfish is the clean path; CLI is the crowbar; auto tries both so old firmware can stop being dramatic.
def _restart_worker(target_host, args, g, cfg: AppConfig):
    method = str(getattr(args, "method", "redfish") or "redfish").lower()
    if method == "cli":
        try:
            payload = _run_cli_reboot_command(target_host, g, cfg, command=getattr(args, "command", "sys rst 1") or "sys rst 1")
            payload["action"] = "restart"
            payload["method"] = "cli"
            payload["nickname"] = payload.get("nickname") or payload.get("alias") or ""
            return _attach_restart_wait(payload, args, g)
        except Exception as exc:
            host_ip, alias = cfg.resolve_host_label(target_host)
            return {"ok": False, "action": "restart", "method": "cli", "requested_host": target_host, "host": host_ip, "nickname": alias or "", "alias": alias, "error": str(exc)}

    rt = _resolve_runtime_for_host(target_host, g, cfg)
    client = rt['client']
    user = rt['user']
    pw = rt['pw']
    cookie = None
    created_session = False
    redfish_error = None
    try:
        old_cached = None if getattr(g, "fresh_session", False) else _session_cache_get(client.base, user)
        cookie = client.login_cookie(user, pw, fresh=getattr(g, "fresh_session", False), validate_cached=False)
        created_session = old_cached is None or int(old_cached) != int(cookie)
        try:
            resp = client.rf_post_cookie(RF_MANAGER_RESET, {"ResetType": "ForceRestart"}, user, pw, cookie)
        except requests.HTTPError as exc:
            if not _is_auth_http_error(exc):
                raise
            _session_cache_drop_if_matches(client.base, user, cookie)
            cookie = client.login_cookie(user, pw, fresh=True)
            created_session = True
            resp = client.rf_post_cookie(RF_MANAGER_RESET, {"ResetType": "ForceRestart"}, user, pw, cookie)
        payload = {"ok": True, "action": 'restart', "method": "redfish", "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "", "base": rt['base'],
                   "status_code": resp.status_code, "data": client.response_data(resp), "cookie": cookie, "created_session": created_session}
        if not g.keep_session:
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        return _attach_restart_wait(payload, args, g)
    except requests.HTTPError as e:
        redfish_error = f"HTTP {getattr(e.response, 'status_code', '?')}"
        payload = {"ok": False, "action": 'restart', "method": method, "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "", "base": rt['base'],
                   "error": redfish_error, "body": getattr(e.response, 'text', '')}
        if cookie is not None and not g.keep_session:
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        if method == "auto":
            try:
                cli_payload = _run_cli_reboot_command(target_host, g, cfg, command=getattr(args, "command", "sys rst 1") or "sys rst 1")
                cli_payload.update({"action": "restart", "method": "auto", "fallback": "cli", "redfish_error": redfish_error, "nickname": cli_payload.get("nickname") or cli_payload.get("alias") or ""})
                return _attach_restart_wait(cli_payload, args, g)
            except Exception as cli_exc:
                payload["cli_error"] = str(cli_exc)
        return payload
    except Exception as e:
        redfish_error = str(e)
        payload = {"ok": False, "action": 'restart', "method": method, "requested_host": target_host, "host": rt['host'], "nickname": rt.get("alias") or "", "base": rt['base'], "error": redfish_error}
        if cookie is not None and not g.keep_session:
            payload['cleanup'] = _cleanup_current_session(client, user, pw, cookie)
        if method == "auto":
            try:
                cli_payload = _run_cli_reboot_command(target_host, g, cfg, command=getattr(args, "command", "sys rst 1") or "sys rst 1")
                cli_payload.update({"action": "restart", "method": "auto", "fallback": "cli", "redfish_error": redfish_error, "nickname": cli_payload.get("nickname") or cli_payload.get("alias") or ""})
                return _attach_restart_wait(cli_payload, args, g)
            except Exception as cli_exc:
                payload["cli_error"] = str(cli_exc)
        return payload

# Do the parallel host run work here and keep the messy details out of the call site.
# This emits progress even for one-host operations, because a single stuck PDU can still waste real minutes.
def _parallel_host_run(targets, worker, args, g, cfg, label: str = "host-run"):
    results = []
    max_workers = g.parallel if g.parallel is not None else DEFAULT_PARALLEL
    progress = ProgressReporter(str(label or "host-run"), len(targets), enabled=_progress_enabled(args, g, len(targets)), interval=getattr(g, "progress_interval", 0.0))
    ex = ThreadPoolExecutor(max_workers=max_workers)
    futmap = {ex.submit(worker, host, args, g, cfg): host for host in targets}
    interrupted = False
    try:
        for fut in as_completed(futmap):
            try:
                item = fut.result()
                results.append(item)
                progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or item.get('requested_host') or futmap[fut]}")
            except Exception as exc:
                failed_host, failed_nick = cfg.resolve_host_label(futmap[fut])
                item = result_from_exception(exc, str(label or "host-run"), requested_host=futmap[fut], host=failed_host, nickname=failed_nick or "")
                results.append(item)
                progress.advance(ok=False, detail=f"host={failed_host} error={_short_exception(exc)}")
    except KeyboardInterrupt:
        interrupted = True
        for fut in futmap:
            fut.cancel()
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)
        results.append(interrupted_result(str(label or "host-run")))
        raise
    finally:
        if not interrupted:
            try:
                ex.shutdown(wait=True, cancel_futures=False)
            except TypeError:
                ex.shutdown(wait=True)
    results.sort(key=lambda item: item.get('host', ''))
    return results

# Do the scalar items work here and keep the messy details out of the call site.
def _scalar_items(prefix, obj):
    rows = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                continue
            rows.append([prefix, k, _cell_text(v)])
    return rows

# Handle the session-side level rank work here without chewing through all ten slots.
def _session_level_rank(level):
    return {'FULL': 3, 'WARN': 2, 'OK': 1}.get(str(level).upper(), 0)

# Handle the session-side count csv rows work here without chewing through all ten slots.
SESSION_COUNT_CSV_HEADER = ["index", "date", "time", "host", "nickname", "active", "limit", "warn_at", "level", "session_timeout", "block_timeout"]

# Turn session count payloads into CSV rows with the same host/nickname identity columns as other reports.
def _session_count_csv_rows(payloads, warn_at):
    date_str, time_str = now_date_time()
    rows = []
    ordered = []
    for p in payloads:
        if not p.get('ok'):
            continue
        service = p.get('service') or {}
        coll = p.get('collection') or {}
        summary = p.get('summary') or _session_count_summary(service, coll, warn_at)
        ordered.append((p.get('host'), summary))
    ordered.sort(key=lambda item: (-_session_level_rank(item[1].get('level')), -int(item[1].get('active') or 0), str(item[0] or '')))
    for idx, (host, summary) in enumerate(ordered, start=1):
        rows.append({
            'index': idx, 'date': date_str, 'time': time_str, 'host': host or '',
            'active': summary.get('active', ''), 'limit': summary.get('limit', ''),
            'warn_at': summary.get('warn_at', ''), 'level': summary.get('level', ''),
            'session_timeout': summary.get('session_timeout', ''), 'block_timeout': summary.get('block_timeout', ''),
        })
    return rows

# Handle the session-side payloads work here without chewing through all ten slots.
def _print_session_payloads(action, payloads, warn_at, g=None):
    ok_rows = [p for p in payloads if p.get('ok')]
    bad_rows = [p for p in payloads if not p.get('ok')]
    if action in ('count', 'list', 'info'):
        summary_rows = []
        member_rows = []
        service_rows = []
        level_counts = {'FULL': 0, 'WARN': 0, 'OK': 0}
        for p in ok_rows:
            service = p.get('service') or {}
            coll = p.get('collection') or {}
            summary = p.get('summary') or _session_count_summary(service, coll, warn_at)
            level = str(summary.get('level') or '').upper()
            if level in level_counts:
                level_counts[level] += 1
            summary_rows.append([p.get('host'), p.get('nickname') or "", _session_cache_pdu_label(p.get('host'), p.get('nickname') or ""), summary.get('active'), summary.get('limit'), summary.get('warn_at'), summary.get('level'), summary.get('session_timeout'), summary.get('block_timeout')])
            if action in ('list', 'info'):
                details = p.get('members') or {}
                coll_members = _session_member_paths(coll)
                for path in coll_members:
                    member_rows.append([p.get('host'), p.get('nickname') or "", _session_cache_pdu_label(p.get('host'), p.get('nickname') or ""), *_session_member_summary(details.get(path), path, p.get('cookie')).values()])
            if action in ('info',):
                service_rows.append([p.get('host'), p.get('nickname') or "", _session_cache_pdu_label(p.get('host'), p.get('nickname') or ""), _cell_text(_find_first_scalar_by_keys(service, ['SessionTimeout'])), _cell_text(_find_first_scalar_by_keys(service, ['BlockTimeout'])), _cell_text(_find_first_scalar_by_keys(service, ['ServiceEnabled', 'Status']))])
        summary_rows.sort(key=lambda row: (-_session_level_rank(row[6]), -int(row[3] or 0), str(row[2] or '')))
        member_rows.sort(key=lambda row: (str(row[2] or ''), row[8] or '', row[3] or ''))
        service_rows.sort(key=lambda row: str(row[0] or ''))
        if summary_rows:
            emit_summary_table(g, 'Session counts', ['Host', 'Nickname', 'PDU', 'Active', 'Limit', 'Warn At', 'Level', 'SessionTimeout', 'BlockTimeout'], summary_rows)
            print(f"Pressure summary: FULL={level_counts['FULL']} WARN={level_counts['WARN']} OK={level_counts['OK']}")
        elif bad_rows:
            print('Session counts: no successful results.')
        if member_rows:
            print_ascii_table('Sessions', ['Host', 'Nickname', 'PDU', 'ID', 'Path', 'User', 'Name', 'State', 'Created', 'Current'], member_rows)
        if action == 'info' and service_rows:
            print_ascii_table('SessionService', ['Host', 'Nickname', 'PDU', 'SessionTimeout', 'BlockTimeout', 'Status'], service_rows)
    elif action in ('login',):
        rows = [[p.get('host'), p.get('cookie'), 'reused' if not p.get('created_session') else 'new'] for p in ok_rows]
        print_ascii_table('Session login', ['Host', 'Cookie', 'Session'], rows)
    elif action in ('delete-all',):
        rows = []
        deleted_rows = []
        for p in ok_rows:
            data = p.get('data') or {}
            rows.append([p.get('host'), data.get('deleted'), data.get('skipped'), data.get('failed'), data.get('remaining'), data.get('oldest') or 'all'])
            for item in data.get('results') or []:
                if item.get('deleted'):
                    s = item.get('summary') or {}
                    deleted_rows.append([p.get('host'), s.get('id', ''), s.get('user', ''), s.get('created', ''), item.get('path')])
        print_ascii_table('Session delete-all', ['Host', 'Deleted', 'Skipped', 'Failed', 'Remaining', 'Scope'], rows)
        if deleted_rows:
            print_ascii_table('Deleted sessions', ['Host', 'ID', 'User', 'Created', 'Path'], deleted_rows)
    elif action in ('delete',):
        rows = [[p.get('host'), p.get('status_code'), (p.get('member_summary') or {}).get('id', ''), (p.get('member_summary') or {}).get('user', ''), p.get('path')] for p in ok_rows]
        print_ascii_table('Session delete', ['Host', 'HTTP', 'ID', 'User', 'Path'], rows)
    elif action in ('get',):
        rows = [[p.get('host'), (p.get('member_summary') or {}).get('id', ''), (p.get('member_summary') or {}).get('user', ''), (p.get('member_summary') or {}).get('created', ''), p.get('path')] for p in ok_rows]
        print_ascii_table('Session get', ['Host', 'ID', 'User', 'Created', 'Path'], rows)
        scalar_rows = []
        for p in ok_rows:
            scalar_rows.extend(_scalar_items(p.get('host'), p.get('data') or {}))
        if scalar_rows:
            print_ascii_table('Session details', ['Host', 'Field', 'Value'], scalar_rows)
    elif action in ('service-get', 'service-set'):
        rows = []
        for p in ok_rows:
            src = p.get('service') or p.get('request') or p.get('data') or {}
            rows.append([p.get('host'), _cell_text(_find_first_scalar_by_keys(src, ['SessionTimeout'])), _cell_text(_find_first_scalar_by_keys(src, ['BlockTimeout'])), _cell_text(p.get('status_code', ''))])
        print_ascii_table(f'Session {action}', ['Host', 'SessionTimeout', 'BlockTimeout', 'HTTP'], rows)
    elif action in ('root', 'create'):
        scalar_rows = []
        for p in ok_rows:
            scalar_rows.extend(_scalar_items(p.get('host'), p.get('data') or {}))
        if scalar_rows:
            print_ascii_table(f'Session {action}', ['Host', 'Field', 'Value'], scalar_rows)
        else:
            rows = [[p.get('host'), p.get('status_code', ''), 'reused' if not p.get('created_session') else 'new'] for p in ok_rows]
            print_ascii_table(f'Session {action}', ['Host', 'HTTP', 'Session'], rows)
    if bad_rows:
        err_rows = [[p.get('host') or p.get('requested_host'), p.get('error', 'error'), _cell_text(p.get('body', ''))] for p in bad_rows]
        print_ascii_table('Session failures', ['Host', 'Error', 'Body'], err_rows)

# Render restart payloads for the terminal in a form a human can actually read.
# Show the method because Redfish vs CLI matters when firmware starts doing interpretive dance.
def _print_restart_payloads(payloads):
    wait_used = any(isinstance(p.get("wait"), dict) for p in payloads)
    ok_rows = []
    for p in payloads:
        if not p.get('ok'):
            continue
        data = p.get('data') or {}
        msg = data.get('message') or data.get('Message') or data.get('raw_text', '')
        if p.get('fallback') == 'cli':
            msg = f"CLI fallback used after Redfish failed: {p.get('redfish_error', '')}"
        elif p.get('method') == 'cli':
            msg = 'CLI reboot command sent'
        nick = p.get('nickname') or p.get('alias') or 'no nick'
        row = [p.get('host'), nick, p.get('method', 'redfish'), p.get('status_code', ''), _cell_text(msg), ('reused' if not p.get('created_session') else 'new')]
        if wait_used:
            wait = p.get("wait") or {}
            wait_status = wait.get("status", "not requested")
            wait_elapsed = wait.get("elapsed_seconds", "")
            wait_detail = wait.get("detail", "")
            row.extend([wait_status, wait_elapsed, _cell_text(wait_detail, 80)])
        ok_rows.append(row)
    if ok_rows:
        headers = ['Host', 'Nickname', 'Method', 'HTTP', 'Message', 'Session']
        if wait_used:
            headers.extend(['Wait', 'Wait Sec', 'Wait Detail'])
        print_ascii_table('Restart results', headers, ok_rows)
    bad_rows = []
    for p in payloads:
        if p.get('ok'):
            continue
        msg = p.get('error', 'error')
        if p.get('cli_error'):
            msg = f"{msg}; CLI fallback failed: {p.get('cli_error')}"
        bad_rows.append([p.get('host') or p.get('requested_host'), p.get('nickname') or p.get('alias') or 'no nick', p.get('method', ''), msg, _cell_text(p.get('body', ''))])
    if bad_rows:
        print_ascii_table('Restart failures', ['Host', 'Nickname', 'Method', 'Error', 'Body'], bad_rows)



# Render session cache entries without exposing raw tokens.
def _print_session_cache_show(entries: List[Dict[str, Any]]) -> None:
    rows = [[e.get("pdu"), e.get("host"), e.get("nickname") or "", e.get("user"), e.get("scheme"), e.get("token"), e.get("updated_at")] for e in entries]
    if rows:
        print_ascii_table("Session cache", ["PDU", "IP/Host", "Nickname", "User", "Scheme", "Token", "Updated"], rows)
    else:
        print("Session cache: no cached sessions.")

# Handle session cache show/clear without creating or touching remote PDU sessions.
def run_session_cache(args, g, cfg: AppConfig) -> int:
    sub = getattr(args, "cache_action", None)
    if not sub:
        item = make_error("usage_error", "provide session cache show or session cache clear", operation="session cache", exit_code=EXIT_USAGE)
        if getattr(args, "json", False):
            emit_json({"ok": False, "action": "cache", "exit_code": EXIT_USAGE, "results": [item]})
        else:
            print("Error: provide session cache show or session cache clear.")
        return EXIT_USAGE
    targets = _resolve_targets(g, args, cfg)
    user_filter = getattr(g, "user", None)
    if sub == "show":
        entries = [e for e in _session_cache_entries(cfg) if _session_cache_entry_matches_target(e, targets, cfg)]
        if user_filter:
            entries = [e for e in entries if str(e.get("user") or "").strip().lower() == str(user_filter).strip().lower()]
        if getattr(args, "json", False):
            emit_json({"ok": True, "action": "cache", "cache_action": "show", "count": len(entries), "results": entries})
        else:
            _print_session_cache_show(entries)
        return EXIT_OK
    if sub == "clear":
        clear_all = bool(getattr(args, "all", False))
        if not clear_all and not targets:
            item = make_error("config_error", "session cache clear requires --all or a host selector", operation="session cache", exit_code=EXIT_CONFIG)
            if getattr(args, "json", False):
                emit_json({"ok": False, "action": "cache", "cache_action": "clear", "exit_code": EXIT_CONFIG, "results": [item]})
            else:
                print("Error: session cache clear requires --all or a host selector.")
            return EXIT_CONFIG
        removed, retained = _session_cache_clear_entries(cfg, targets, user_filter=user_filter, clear_all=clear_all)
        if getattr(args, "json", False):
            emit_json({"ok": True, "action": "cache", "cache_action": "clear", "removed_count": len(removed), "remaining_count": len(retained), "removed": removed})
        else:
            print(f"Session cache clear: removed {len(removed)} cached session(s); {len(retained)} remaining.")
            if removed:
                _print_session_cache_show(removed)
        return EXIT_OK
    item = make_error("usage_error", f"unknown session cache action: {sub}", operation="session cache", exit_code=EXIT_USAGE)
    if getattr(args, "json", False):
        emit_json({"ok": False, "action": "cache", "cache_action": sub, "exit_code": EXIT_USAGE, "results": [item]})
    else:
        print(f"Error: unknown session cache action: {sub}")
    return EXIT_USAGE

# This is the session handler that turns parsed args into real work.
def run_session(args, g, cfg: AppConfig) -> int:
    if getattr(args, "session_action", None) == "cache":
        return run_session_cache(args, g, cfg)
    if getattr(args, "cache_action", None):
        print("Error: session cache_action is only valid with session cache.")
        return EXIT_USAGE
    targets = _resolve_targets(g, args, cfg)
    if not targets:
        item = make_error("config_error", "provide --host, --hosts, or --host-file", operation="session", exit_code=EXIT_CONFIG)
        if args.json:
            emit_json({"ok": False, "action": args.session_action, "exit_code": EXIT_CONFIG, "summary": summarize_results([item]), "results": [item]})
        else:
            print("Error: provide --host, --hosts, or --host-file.")
        return EXIT_CONFIG
    try:
        payloads = _parallel_host_run(targets, _session_worker, args, g, cfg, label="session")
    except KeyboardInterrupt:
        item = interrupted_result("session")
        if args.json:
            emit_json({"ok": False, "action": args.session_action, "exit_code": EXIT_INTERRUPTED, "summary": summarize_results([item]), "results": [item]})
        return EXIT_INTERRUPTED
    rc = exit_code_for_results(payloads)
    if args.json:
        emit_json({"ok": rc == EXIT_OK, "action": args.session_action, "exit_code": rc, "summary": summarize_results(payloads), "results": payloads})
    else:
        _print_session_payloads(args.session_action, payloads, args.warn_at, g)
        emit_run_summary(g, "Session run summary", payloads)
    if getattr(args, "csv", None) and args.session_action == "count":
        rows = _session_count_csv_rows(payloads, args.warn_at)
        try:
            target, write_header = _csv_target_for_append(args.csv, SESSION_COUNT_CSV_HEADER, getattr(args, "csv_header", "auto"))
            with open(target, "a", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=SESSION_COUNT_CSV_HEADER)
                if write_header:
                    writer.writeheader()
                for row in rows:
                    csv_row = _row_with_nickname(row)
                    writer.writerow({k: csv_row.get(k, "") for k in SESSION_COUNT_CSV_HEADER})
        except Exception as exc:
            logger.error("session count csv: failed to write %s: %s", args.csv, exc)
    logger.info("session: sub=%s hosts=%d rc=%s", args.session_action, len(targets), rc)
    return rc

# This is the restart handler that turns parsed args into real work.
def run_restart(args, g, cfg: AppConfig) -> int:
    targets = _resolve_targets(g, args, cfg)
    if not targets:
        item = make_error("config_error", "provide --host, --hosts, or --host-file", operation="restart", exit_code=EXIT_CONFIG)
        if args.json:
            emit_json({"ok": False, "action": "restart", "exit_code": EXIT_CONFIG, "summary": summarize_results([item]), "results": [item]})
        else:
            print("Error: provide --host, --hosts, or --host-file.")
        return EXIT_CONFIG
    try:
        payloads = _parallel_host_run(targets, _restart_worker, args, g, cfg, label="restart")
    except KeyboardInterrupt:
        item = interrupted_result("restart")
        if args.json:
            emit_json({"ok": False, "action": "restart", "exit_code": EXIT_INTERRUPTED, "summary": summarize_results([item]), "results": [item]})
        return EXIT_INTERRUPTED
    rc = exit_code_for_results(payloads)
    if args.json:
        emit_json({"ok": rc == EXIT_OK, "action": "restart", "method": getattr(args, "method", "redfish"), "exit_code": rc, "summary": summarize_results(payloads), "results": payloads})
    else:
        _print_restart_payloads(payloads)
        emit_run_summary(g, "Restart run summary", payloads)
    logger.info("restart: hosts=%d rc=%s", len(targets), rc)
    return rc

# Outlet table columns live here so table rendering does not depend on vibes, incense, or copy-paste archaeology.
# Keep presets small and explicit because wide terminal tables can turn into spreadsheet cosplay fast.
OUTLET_COLUMN_ORDER = [
    "host", "outlet", "name", "breaker_name", "power_control", "on_delay", "off_delay",
    "current_a", "power_w", "power_factor", "state_on_startup", "reboot_duration_s",
]
OUTLET_COLUMN_HEADERS = {
    "host": "Host",
    "outlet": "Outlet",
    "name": "Outlet Name",
    "breaker_name": "Breaker Name",
    "power_control": "Power Control",
    "on_delay": "On Delay",
    "off_delay": "Off Delay",
    "current_a": "Current",
    "power_w": "Power",
    "power_factor": "Power Factor",
    "state_on_startup": "State on Startup",
    "reboot_duration_s": "Reboot Duration (s)",
}
OUTLET_COLUMN_ALIASES = {
    "hostname": "host", "ip": "host", "host_ip": "host",
    "port": "outlet", "outlet_num": "outlet", "outlet_number": "outlet",
    "outlet_name": "name", "label": "name",
    "breaker": "breaker_name",
    "state": "power_control", "power_state": "power_control",
    "current": "current_a", "amps": "current_a", "current_amps": "current_a",
    "power": "power_w", "watts": "power_w", "power_watts": "power_w",
    "pf": "power_factor",
    "startup": "state_on_startup", "startup_state": "state_on_startup",
    "reboot_duration": "reboot_duration_s", "reboot": "reboot_duration_s",
}
OUTLET_COMPACT_COLUMNS = ["host", "outlet", "name", "power_control", "current_a", "power_w", "power_factor"]
OUTLET_WEBUI_COLUMNS = [
    "host", "outlet", "name", "breaker_name", "power_control", "on_delay", "off_delay",
    "current_a", "power_w", "power_factor", "state_on_startup", "reboot_duration_s",
]
OUTLET_POWERWATCH_COLUMNS = [
    "host", "outlet", "name", "breaker_name", "power_control",
    "current_a", "power_w", "power_factor",
]
OUTLET_TABLE_PRESETS = {
    "full": list(OUTLET_COLUMN_ORDER),
    "compact": list(OUTLET_COMPACT_COLUMNS),
    "webui": list(OUTLET_WEBUI_COLUMNS),
    "powerwatch": list(OUTLET_POWERWATCH_COLUMNS),
}

# Keep _normalize_outlet_column_name fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _normalize_outlet_column_name(token: str) -> str:
    raw = str(token or "").strip().lower()
    if not raw:
        raise ValueError("empty column token")
    if raw.startswith("col") and raw[3:].isdigit():
        idx = int(raw[3:])
        if 1 <= idx <= len(OUTLET_COLUMN_ORDER):
            return OUTLET_COLUMN_ORDER[idx - 1]
        raise ValueError(f"unknown column token: {token}")
    raw = raw.replace("-", "_").replace(" ", "_")
    raw = OUTLET_COLUMN_ALIASES.get(raw, raw)
    if raw not in OUTLET_COLUMN_HEADERS:
        raise ValueError(f"unknown column token: {token}")
    return raw

# Resolve outlet columns once here so the rest of the file can stop guessing.
def _resolve_outlet_columns(table_mode: str = "compact", table_cols: Optional[str] = None, table_preset: Optional[str] = None, multi_host: bool = False) -> List[str]:
    if table_cols:
        cols = []
        for part in str(table_cols).split(','):
            col = _normalize_outlet_column_name(part)
            if col not in cols:
                cols.append(col)
    else:
        preset_key = str(table_preset or '').strip().lower()
        if preset_key:
            if preset_key not in OUTLET_TABLE_PRESETS:
                raise ValueError(f"unknown table preset: {table_preset}")
            cols = list(OUTLET_TABLE_PRESETS[preset_key])
        else:
            cols = list(OUTLET_COMPACT_COLUMNS if str(table_mode).lower() == 'compact' else OUTLET_COLUMN_ORDER)
    if multi_host and 'host' not in cols:
        cols.insert(0, 'host')
    return cols

# Render render outlet rows in a way a human can scan without a headache.
def _render_outlet_rows(rows, use_color: bool, host: Optional[str] = None, table_mode: str = 'compact', table_cols: Optional[str] = None, table_preset: Optional[str] = None, multi_host: bool = False):
    cols = _resolve_outlet_columns(table_mode=table_mode, table_cols=table_cols, table_preset=table_preset, multi_host=multi_host)
    rendered = []
    for row in rows:
        row_host = host or ""
        payload = row
        if isinstance(row, (list, tuple)) and row:
            first = row[0]
            looks_like_host = isinstance(first, str) and ('.' in first or ':' in first or re.search(r'[A-Za-z]', first))
            if multi_host or (looks_like_host and len(row) >= 12):
                row_host = first
                payload = row[1:]
        d = _row_outlet(payload)
        state = str(d.get('power_control', '')).lower()
        record = {
            'host': row_host,
            'outlet': d['outlet'],
            'name': d['name'],
            'breaker_name': d['breaker_name'],
            'power_control': colorize(str(d['power_control']), state, use_color),
            'on_delay': d['on_delay'],
            'off_delay': d['off_delay'],
            'current_a': d['current_a'],
            'power_w': d['power_w'],
            'power_factor': d['power_factor'],
            'state_on_startup': d['state_on_startup'],
            'reboot_duration_s': d['reboot_duration_s'],
        }
        rendered.append([record.get(col, '') for col in cols])
    headers = [OUTLET_COLUMN_HEADERS[col] for col in cols]
    return headers, rendered

# Show table here without making the display look like a crash dump.
def print_table(title: str, rows, use_color: bool, host: Optional[str] = None, table_mode: str = 'compact', table_cols: Optional[str] = None, table_preset: Optional[str] = None) -> None:
    headers, rendered = _render_outlet_rows(rows, use_color=use_color, host=host, table_mode=table_mode, table_cols=table_cols, table_preset=table_preset, multi_host=False)
    print_ascii_table(title, headers, rendered)

# Show batch table here without making the display look like a crash dump.
def print_batch_table(title: str, rows, use_color: bool, table_mode: str = 'compact', table_cols: Optional[str] = None, table_preset: Optional[str] = None) -> None:
    headers, rendered = _render_outlet_rows(rows, use_color=use_color, host=None, table_mode=table_mode, table_cols=table_cols, table_preset=table_preset, multi_host=True)
    print_ascii_table(title, headers, rendered)

# Render add outlet table args in a way a human can scan without a headache.
def _add_outlet_table_args(ap):
    ap.add_argument('--table-mode', choices=['full', 'compact'], default='compact', help='Outlet table density: compact (default) or full')
    ap.add_argument('--table-preset', choices=['webui', 'compact', 'powerwatch', 'full'], help='Saved outlet column preset. table-cols overrides this when both are provided')
    ap.add_argument('--table-cols', help='Comma-separated outlet columns by name or colN, e.g. "host,outlet,name,power_w" or "col1,col3,col9"')

# Assemble global parser in one spot instead of scattering boilerplate around the file.

# These endpoints cover the first-pass network/bootstrap chores from the vendor workflow.
XHR_NETWORK_ETH0 = "/xhrnetworkset.jsp"
XHR_NETWORK_ETH1 = "/xhrseteth1.jsp"
XHR_DNS_SET = "/xhrdnsset.jsp"
XHR_HTTP_POST = "/xhrhttppost.jsp"
XHR_DATETIME_POST = "/xhrdatetimepost.jsp"
XHR_DST_SET = "/dst_set"
RF_NETWORK_PROTOCOL = "/redfish/v1/Managers/1/NetworkProtocol"
RF_SYSLOG = "/redfish/v1/EventService/Subscriptions/Syslog"
RF_ETHERNET_PORT_FMT = "/redfish/v1/Systems/1/Processors/1/SystemInterface/ExternalInterfaces/{eth}/EthernetPort"

# Parse the usual yes/no mess into a real boolean instead of pretending strings are enough.
def _parse_boolish(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in {"1", "true", "yes", "y", "on", "enable", "enabled"}:
        return True
    if s in {"0", "false", "no", "n", "off", "disable", "disabled"}:
        return False
    raise ValueError(f"invalid boolean value: {value}")

# Keep the string-to-bool argparse hook in one spot so every config subcommand uses the same rules.
def _bool_arg(value: str) -> bool:
    return _parse_boolish(value)

# Pull common host/auth/client state together before the config code starts growing tentacles.
def _config_context(g, cfg: AppConfig) -> Tuple[str, str, str, str, PDUClient, DefaultsBundle]:
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError("missing credentials: provide --user/--password or add [auth] to config")
    if not g.host:
        raise RuntimeError("missing host: provide --host")
    host_ip, _ = cfg.resolve_host_label(g.host)
    defaults = cfg.defaults()
    base = f"{'http' if (g.http if g.http is not None else defaults.http) else 'https'}://{host_ip}"
    client = _build_client(base, g, defaults)
    return host_ip, base, user, pw, client, defaults

# Send one of the vendor cookie-backed POSTs and hand back the response plus the payload we actually used.
def _config_xhr_apply(client: PDUClient, user: str, pw: str, path: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any], Dict[str, Any]]:
    cookie = client.login_cookie(user, pw, fresh=False, validate_cached=False)
    final_payload = dict(payload)
    final_payload["cookie"] = cookie
    resp = client.post_json(path, final_payload)
    try:
        data = resp.json()
    except Exception:
        data = {"raw_text": resp.text}
    return resp.status_code, final_payload, data

# Send one Redfish write and give the caller the response plus the payload that went over the wire.
def _config_rf_apply(client: PDUClient, user: str, pw: str, method: str, path: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any], Dict[str, Any]]:
    cookie = client.login_cookie(user, pw, fresh=False, validate_cached=False)
    resp = client.rf_request(method, path, headers=client.rf_headers(user, pw, cookie), payload=payload)
    return resp.status_code, payload, client.response_data(resp)

# Build the eth0/eth1 payload from the manual fields without making the caller memorize the vendor enum soup.
def _config_network_payload(args) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"ipmode": 3, "ipautoconfiguration": 1, "ipaddress": "0.0.0.0", "netmask": "0.0.0.0", "gateway": "0.0.0.0", "ipv6_local_address": "", "ipv6_auto_address": "", "ipv6autoconfig": 1, "prefix_v6": 0, "gateway_v6": "::2:0:0"})
    if args.ip_mode is not None:
        payload["ipmode"] = {"ipv4": 1, "ipv6": 2, "both": 3}[args.ip_mode]
    if args.ipv4_mode is not None:
        payload["ipautoconfiguration"] = 1 if args.ipv4_mode == "dhcp" else 0
    if args.ip_address is not None:
        payload["ipaddress"] = args.ip_address
    if args.netmask is not None:
        payload["netmask"] = args.netmask
    if args.gateway is not None:
        payload["gateway"] = args.gateway
    if args.ipv6_mode is not None:
        payload["ipv6autoconfig"] = 1 if args.ipv6_mode == "auto" else 0
    if args.ipv6_address is not None:
        payload["ipv6_local_address"] = args.ipv6_address
    if args.ipv6_auto_address is not None:
        payload["ipv6_auto_address"] = args.ipv6_auto_address
    if args.prefix_v6 is not None:
        payload["prefix_v6"] = args.prefix_v6
    if args.gateway_v6 is not None:
        payload["gateway_v6"] = args.gateway_v6
    return payload

# Build the DNS/hostname payload from the manual fields and keep the checkbox nonsense out of the parser code.
def _config_dns_payload(args) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"override_server": 0, "override_names": 0, "primary_dns": "0.0.0.0", "secondary_dns": "0.0.0.0", "hostname": "", "domain_name": ""})
    if args.override_server is not None:
        payload["override_server"] = 1 if args.override_server else 0
    if args.override_names is not None:
        payload["override_names"] = 1 if args.override_names else 0
    if args.primary_dns is not None:
        payload["primary_dns"] = args.primary_dns
    if args.secondary_dns is not None:
        payload["secondary_dns"] = args.secondary_dns
    if args.hostname is not None:
        payload["hostname"] = args.hostname
    if args.domain_name is not None:
        payload["domain_name"] = args.domain_name
    return payload

# Build the web/rest payload with the fields the manual actually documents for xhrhttppost.jsp.
def _config_web_payload(args) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"gui_http_port": 80, "gui_https_port": 443, "gui_http_enable": False, "gui_https_enable": True, "redfish_enable": True})
    if args.http_port is not None:
        payload["gui_http_port"] = args.http_port
    if args.https_port is not None:
        payload["gui_https_port"] = args.https_port
    if args.http_enable is not None:
        payload["gui_http_enable"] = bool(args.http_enable)
    if args.https_enable is not None:
        payload["gui_https_enable"] = bool(args.https_enable)
    if args.redfish_enable is not None:
        payload["redfish_enable"] = bool(args.redfish_enable)
    return payload

# Toggle Redfish by itself here so we do not drag the rest of the web payload into a one-bit change.
def _config_redfish_payload(args) -> Dict[str, Any]:
    desired = args.redfish_enable if getattr(args, "redfish_enable", None) is not None else getattr(args, "enabled", None)
    if desired is None:
        desired = True
    return {"redfish_enable": bool(desired)}

# Build the Redfish NTP payload and keep the caller focused on actual servers instead of payload nesting.
def _config_ntp_payload(args) -> Dict[str, Any]:
    ntp: Dict[str, Any] = {}
    if args.all_options:
        ntp.update({"Port": 123, "ProtocolEnabled": 1, "StaticNameServers": []})
    if args.port is not None:
        ntp["Port"] = args.port
    if args.enabled is not None:
        ntp["ProtocolEnabled"] = 1 if args.enabled else 0
    servers = []
    if args.server:
        servers.append(args.server)
    if args.server2:
        servers.append(args.server2)
    if servers or args.all_options:
        ntp["StaticNameServers"] = servers
    return {"NTP": ntp}

# Build the Syslog payload from the documented Redfish fields without making protocol mapping everybody's problem.
def _config_syslog_payload(args) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"SyslogEnabled": 1, "SyslogAddress": "", "SyslogPort": 514, "SyslogProtocol": 0})
    if args.enabled is not None:
        payload["SyslogEnabled"] = 1 if args.enabled else 0
    if args.address is not None:
        payload["SyslogAddress"] = args.address
    if args.port is not None:
        payload["SyslogPort"] = args.port
    if args.protocol is not None:
        payload["SyslogProtocol"] = {"udp": 0, "tcp": 1, "tls": 2}[args.protocol]
    return payload

# Build the link-speed payload using the manual's three documented speed modes.
def _config_link_payload(args) -> Dict[str, Any]:
    if args.speed == "auto":
        return {"SpeedMbps": "AutoNegotiate", "AutoNeg": True}
    if args.speed == "10100":
        return {"SpeedMbps": "10/100", "AutoNeg": False}
    return {"SpeedMbps": "1000", "AutoNeg": False}

# Strip the pretty separators out of a date token so the box gets the compact digits it expects.
def _normalize_date_token(value: str) -> str:
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    if len(digits) not in {6, 8}:
        raise ValueError("date must reduce to 6 or 8 digits, like YYMMDD or YYYYMMDD")
    return digits

# Strip the pretty separators out of a time token so the box gets HHMMSS instead of punctuation soup.
def _normalize_time_token(value: str) -> str:
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    if len(digits) != 6:
        raise ValueError("time must reduce to 6 digits, like HHMMSS")
    return digits

# Build the datetime/timezone payload around the manual's xhrdatetimepost.jsp fields.
def _config_time_payload(args, seld_pdu: int) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"timezone": 1002, "date": "111111", "time": "000000", "chkautotimeadjust": 0, "radiouserorntp": 2, "ipfirsttimeserv": "0.0.0.0", "ipesecondtimeserv": "0.0.0.0", "offset": 0, "reset": 0, "seldPdu": seld_pdu})
    if args.timezone_enum is not None:
        payload["timezone"] = args.timezone_enum
    if getattr(args, "date", None) is not None:
        payload["date"] = _normalize_date_token(args.date)
    if getattr(args, "time", None) is not None:
        payload["time"] = _normalize_time_token(args.time)
    if args.auto_time_adjust is not None:
        payload["chkautotimeadjust"] = 1 if args.auto_time_adjust else 0
    if args.time_source is not None:
        payload["radiouserorntp"] = {"manual": 1, "ntp": 2}[args.time_source]
    if args.server is not None:
        payload["ipfirsttimeserv"] = args.server
    if args.server2 is not None:
        payload["ipesecondtimeserv"] = args.server2
    if args.offset is not None:
        payload["offset"] = args.offset
    if args.reset_after is not None:
        payload["reset"] = 1 if args.reset_after else 0
    if args.seld_pdu is not None:
        payload["seldPdu"] = args.seld_pdu
    elif args.all_options and "seldPdu" not in payload:
        payload["seldPdu"] = seld_pdu
    return payload

# Build the daylight-saving payload from the documented dst_set fields instead of making you hand-roll JSON.
def _config_dst_payload(args) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if args.all_options:
        payload.update({"s_month": 3, "s_week": 4, "s_day": 1, "s_hour": 1, "s_minute": 0, "s_second": 0, "e_month": 11, "e_week": 1, "e_day": 1, "e_hour": 1, "e_minute": 0, "e_second": 0, "offset": 60, "enable": True})
    for field in ("s_month", "s_week", "s_day", "s_hour", "s_minute", "s_second", "e_month", "e_week", "e_day", "e_hour", "e_minute", "e_second"):
        value = getattr(args, field, None)
        if value is not None:
            payload[field] = value
    if args.offset is not None:
        payload["offset"] = args.offset
    if args.enabled is not None:
        payload["enable"] = bool(args.enabled)
    return payload

# Normalize a CSV column name once so host, target_host, target-host and cousins stop fighting.
def _config_csv_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")

# Read config CSV rows and keep the original line number around for nicer error reporting.
def _config_csv_rows(path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise RuntimeError("CSV input is missing a header row")
        for lineno, row in enumerate(reader, start=2):
            norm = {"__line__": lineno}
            for key, value in (row or {}).items():
                if key is None:
                    continue
                norm[_config_csv_key(key)] = value.strip() if isinstance(value, str) else value
            if any(str(v).strip() for k, v in norm.items() if not str(k).startswith("__")):
                rows.append(norm)
    return rows

# Coerce per-row CSV values into the same types the argparse path would have produced.
def _config_row_value(attr: str, value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
    if value == "":
        return None
    bool_fields = {"all_options", "override_server", "override_names", "http_enable", "https_enable", "redfish_enable", "enabled", "auto_time_adjust", "reset_after"}
    int_fields = {"prefix_v6", "http_port", "https_port", "port", "timezone_enum", "offset", "seld_pdu", "s_month", "s_week", "s_day", "s_hour", "s_minute", "s_second", "e_month", "e_week", "e_day", "e_hour", "e_minute", "e_second"}
    if attr in bool_fields:
        return _parse_boolish(value)
    if attr in int_fields:
        return int(str(value).strip())
    return value

# Merge one CSV row on top of the CLI args so a row can override the shared defaults cleanly.
def _apply_config_row_overrides(args, row: Dict[str, Any]):
    merged = argparse.Namespace(**vars(args))
    aliases = {"domain": "domain_name", "dns1": "primary_dns", "dns2": "secondary_dns", "https": "https_enable", "http": "http_enable", "ntp1": "server", "ntp2": "server2", "timezone": "timezone_enum", "timesource": "time_source", "reset": "reset_after", "seldpdu": "seld_pdu", "syslog_address": "address", "syslog_protocol": "protocol", "syslog_enabled": "enabled"}
    for key, value in row.items():
        if str(key).startswith("__") or key in {"host", "target_host", "target", "device", "ip"}:
            continue
        attr = aliases.get(key, key)
        if hasattr(merged, attr):
            coerced = _config_row_value(attr, value)
            if coerced is not None:
                setattr(merged, attr, coerced)
    return merged

# Gather config targets from host flags and/or a CSV so fleet setup stops being copy-paste purgatory.
def _collect_config_targets(args, g, cfg: AppConfig) -> List[Tuple[str, Dict[str, Any]]]:
    requested: List[str] = []
    if getattr(g, "host", None):
        requested.append(g.host)
    if getattr(args, "hosts", None):
        requested.extend(args.hosts)
    if getattr(args, "host_file", None):
        requested.extend(_load_hosts_from_file(args.host_file))
    deduped = _dedupe_hosts_by_config(requested, cfg)
    if getattr(args, "csv_input", None):
        rows = _config_csv_rows(args.csv_input)
        targets: List[Tuple[str, Dict[str, Any]]] = []
        filters = set(deduped) if deduped else None
        for row in rows:
            host = row.get("host") or row.get("target_host") or row.get("target") or row.get("device") or row.get("ip")
            if not host:
                raise RuntimeError(f"CSV row {row.get('__line__', '?')} is missing a host/target column")
            if filters and host not in filters:
                continue
            targets.append((host, row))
        if not targets:
            raise RuntimeError("CSV input produced no matching hosts")
        return targets
    if deduped:
        return [(host, {}) for host in deduped]
    raise RuntimeError("missing host: provide --host, --hosts, --host-file, or --csv-input")

# Run one config change for one host so the outer loop can stay boring and predictable.
def _run_config_one(args, g, cfg: AppConfig, target_host: str) -> Dict[str, Any]:
    debug_module = DebugModule(getattr(g, "debug", False))
    g2 = argparse.Namespace(**vars(g))
    g2.host = target_host
    g2.debug_module = debug_module
    try:
        host_ip, base, user, pw, client, defaults = _config_context(g2, cfg)
        pduid_lookup = cfg.pduid_map().get(target_host) or cfg.pduid_map().get(str(target_host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
        seld_pdu = g2.pduid if getattr(g2, "pduid", None) is not None else (pduid_lookup or defaults.pduid)
        sub = args.config_action
        endpoint = ""
        category = sub
        method = "POST"
        if sub == "network":
            payload = _config_network_payload(args)
            endpoint = XHR_NETWORK_ETH0 if args.interface == "eth0" else XHR_NETWORK_ETH1
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        elif sub == "dns":
            payload = _config_dns_payload(args)
            endpoint = XHR_DNS_SET
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        elif sub == "web":
            payload = _config_web_payload(args)
            endpoint = XHR_HTTP_POST
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        elif sub == "redfish":
            payload = _config_redfish_payload(args)
            endpoint = XHR_HTTP_POST
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        elif sub == "ntp":
            payload = _config_ntp_payload(args)
            endpoint = RF_NETWORK_PROTOCOL
            method = "PATCH"
            status_code, sent_payload, data = _config_rf_apply(client, user, pw, method, endpoint, payload)
        elif sub == "syslog":
            payload = _config_syslog_payload(args)
            endpoint = RF_SYSLOG
            status_code, sent_payload, data = _config_rf_apply(client, user, pw, method, endpoint, payload)
        elif sub == "link":
            payload = _config_link_payload(args)
            endpoint = RF_ETHERNET_PORT_FMT.format(eth=args.interface.title())
            status_code, sent_payload, data = _config_rf_apply(client, user, pw, method, endpoint, payload)
        elif sub == "time":
            payload = _config_time_payload(args, seld_pdu)
            endpoint = XHR_DATETIME_POST
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        elif sub == "dst":
            payload = _config_dst_payload(args)
            endpoint = XHR_DST_SET
            status_code, sent_payload, data = _config_xhr_apply(client, user, pw, endpoint, payload)
        else:
            raise RuntimeError(f"unknown config subcommand: {sub}")
        return {"ok": True, "category": category, "host": host_ip, "nickname": cfg.resolve_host_label(target_host)[1] or "", "requested_host": target_host, "base": base, "endpoint": endpoint, "method": method, "http_status": status_code, "payload": sent_payload, "response": data, "debug_trace": debug_module.snapshot()}
    except Exception as exc:
        clean_error = _short_exception(exc, f"config {getattr(args, 'config_action', 'config')} failed")
        logger.error("config %s failed for %s: %s", getattr(args, "config_action", "config"), target_host, clean_error)
        logger.debug("config traceback for %s", target_host, exc_info=True)
        host_ip, alias = cfg.resolve_host_label(target_host) if target_host else (target_host, "")
        err = classify_exception(exc, f"config {getattr(args, 'config_action', 'config')}", host=host_ip, nickname=alias or "", requested_host=target_host)
        err.update({"category": getattr(args, "config_action", "config"), "endpoint": "", "method": "", "http_status": err.get("http_status", ""), "payload": {}, "response": {}, "debug_trace": debug_module.snapshot()})
        return err

# Print config results as a tidy pile of tables instead of making you decode a JSON hairball by eye.
def _print_config_results(title: str, results: List[Dict[str, Any]]) -> None:
    summary_rows = [[r.get("host") or r.get("requested_host"), r.get("category"), r.get("endpoint"), r.get("method"), r.get("http_status"), "yes" if r.get("ok") else "no"] for r in results]
    print_ascii_table(title, ["Host", "Category", "Endpoint", "Method", "HTTP", "OK"], summary_rows)
    applied_rows, response_rows, failures = [], [], []
    for r in results:
        host = r.get("host") or r.get("requested_host")
        if r.get("ok"):
            for key, value in (r.get("payload") or {}).items():
                applied_rows.append([host, key, value])
            resp = r.get("response") or {}
            if isinstance(resp, dict):
                for key, value in resp.items():
                    response_rows.append([host, key, value])
        else:
            failures.append([host, r.get("error", "unknown")])
    if applied_rows:
        print_ascii_table("Applied values", ["Host", "Field", "Value"], applied_rows)
    if response_rows:
        print_ascii_table("Response", ["Host", "Field", "Value"], response_rows)
    if failures:
        print_ascii_table("Config failures", ["Host", "Error"], failures)

# Normalize vendor payloads that should be dictionaries but sometimes come back as lists, strings, or haunted confetti.
# Callers can keep using .get() without eating another AttributeError sandwich.
def _payload_dict(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {"items": value}
    if value is None:
        return {}
    return {"raw_value": value}

# Normalize vendor payloads into a list when callers want to iterate without caring what firmware goblin shape arrived.
# Dicts are wrapped, lists pass through, and random junk gets boxed instead of exploding at runtime.
def _payload_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    if value is None:
        return []
    return [value]


# Parse the documented `sys ver` CLI output into firmware/web/boot/language version fields.
# The manual says `sys ver` is the CLI path for firmware/web/boot/language versions, so we ask the horse instead of interrogating random JSON confetti.
def _parse_cli_sys_ver_output(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    patterns = [
        ("firmware_version", r"(?im)^\s*Firmware\s+Version\s*:\s*(.+?)\s*$"),
        ("boot_loader_version", r"(?im)^\s*Boot\s*loader\s+Version\s*:\s*(.+?)\s*$"),
        ("language_version", r"(?im)^\s*LANGUAGE\s+Version\s*:\s*(.+?)\s*$"),
        ("web_version", r"(?im)^\s*Web\s+Version\s*:\s*(.+?)\s*$"),
    ]
    for key, pattern in patterns:
        match = re.search(pattern, text or "")
        if match:
            out[key] = match.group(1).strip()
    return out

# Fetch documented CLI version data with `sys ver`, but keep failure as a note instead of torpedoing inventory.
# SSH on embedded gear is a tiny opera of sadness, so this function returns both parsed fields and the complaint letter.
def _inventory_fetch_cli_versions(target_host: str, g, cfg: AppConfig) -> Tuple[Dict[str, str], str]:
    try:
        result = _run_ssh_cli_command(target_host, g, cfg, "sys ver")
        parsed = _parse_cli_sys_ver_output(result.get("output", ""))
        if not parsed:
            preview = re.sub(r"\s+", " ", result.get("output", "")).strip()
            preview = preview[:160] + ("…" if len(preview) > 160 else "")
            return {}, f"CLI sys ver returned no parseable version fields. Output preview: {preview}"
        return parsed, ""
    except Exception as exc:
        return {}, f"CLI sys ver failed: {exc}"

# Pull usernames out of whatever weird shape the box hands back so the caller gets one sane CSV field.
def _inventory_extract_usernames(data: Any) -> List[str]:
    found: List[str] = []
    # Keep walk fenced off here so command logic does not sprawl across the file like a drunk octopus.
    # Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                low = str(key).strip().lower()
                if low in {"username", "user_name", "login", "userid"} and isinstance(value, str) and value.strip():
                    found.append(value.strip())
                elif re.fullmatch(r'user\d+', low) and isinstance(value, str) and value.strip():
                    found.append(value.strip())
                else:
                    walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)
    walk(data)
    out: List[str] = []
    seen = set()
    for item in found:
        if item not in seen:
            out.append(item)
            seen.add(item)
    return out

# Fetch the legacy user/basic-info blob because the manual says it carries firmware and PDU basics.
def _inventory_fetch_legacy_info(client: PDUClient) -> Dict[str, Any]:
    url = f"{client.base}{XHR_GET_USER_LIST}"
    client._dbg(f"GET {url}")
    resp = client.session.get(url, verify=not client.insecure, timeout=getattr(client, "request_timeout", client.timeout))
    resp.raise_for_status()
    try:
        return _payload_dict(resp.json())
    except Exception:
        return {"raw_text": resp.text}

# Fetch Redfish account names when available so the inventory dump can hand back a one-line users CSV.
def _inventory_fetch_redfish_users(client: PDUClient, auth: HTTPBasicAuth) -> List[str]:
    names: List[str] = []
    try:
        coll = client.rf_get(RF_ACCOUNTS, auth)
        members = client._collect_members(coll)
        for obj, uri in members:
            detail = obj
            if obj.get("__link__") and uri:
                try:
                    detail = client.rf_get(uri, auth)
                except Exception:
                    continue
            if isinstance(detail, dict):
                username = detail.get("UserName") or detail.get("Username") or detail.get("Name")
                if isinstance(username, str) and username.strip():
                    names.append(username.strip())
    except Exception as exc:
        client._dbg(f"inventory account fetch failed: {exc}")
    out: List[str] = []
    seen = set()
    for item in names:
        if item not in seen:
            out.append(item)
            seen.add(item)
    return out

# Build an inventory row from SNMP alone for fast sweeps where web/Redfish/SSH would just drag ass.
# This intentionally avoids _config_context(), so SNMP-only runs do not require web credentials.
def _inventory_snmp_only_one(host: str, g, cfg: AppConfig, args=None) -> Dict[str, Any]:
    debug_module = DebugModule(getattr(g, "debug", False))
    host_ip, alias = cfg.resolve_host_label(host)
    try:
        settings = cfg.snmp_settings(g)
        if settings.get("disabled"):
            raise RuntimeError("SNMP is disabled by --no-snmp; remove --no-snmp or do not use --snmp-only")
        if not settings.get("community"):
            raise RuntimeError("SNMP community is not configured; use --snmp-community or [snmp] community in the INI")
        snmp_inventory, snmp_error = _inventory_fetch_snmp_inventory(host_ip, g, cfg)
        if not snmp_inventory:
            raise RuntimeError(snmp_error or "SNMP returned no inventory fields")
        data = {
            "host": host_ip,
            "nickname": alias or "",
            "requested_host": host,
            "base": f"snmp://{host_ip}",
            "pduid": "",
            "redfish_auto_enabled": False,
            "readback_source": "snmp-only",
            "readback_outlet_count": "",
            "sku": "",
            "serial_number": snmp_inventory.get("serial_number", ""),
            "serial_source": "snmp:pduNamePlateSerialNumber" if snmp_inventory.get("serial_number") else "not exposed by SNMP",
            "firmware_version": snmp_inventory.get("firmware_version", ""),
            "boot_loader_version": "",
            "language_version": "",
            "web_version": "",
            "firmware_source": "snmp:pduNamePlateFirmwareVersion" if snmp_inventory.get("firmware_version") else "",
            "manufacturer": "nVent Enlogic" if any(snmp_inventory.get(k) for k in ("model", "serial_number", "pdu_type")) else "",
            "model": snmp_inventory.get("model", ""),
            "part_number": "",
            "asset_tag": "",
            "mac_eth0": snmp_inventory.get("mac_eth0", ""),
            "mac_eth1": "",
            "pdu_type": snmp_inventory.get("pdu_type", ""),
            "sensor_count": snmp_inventory.get("connected_external_sensor_count", ""),
            "cb_count": snmp_inventory.get("cb_count", ""),
            "pdu_count": "",
            "redfish_outlet_count": "",
            "cli_outlet_count": "",
            "expected_outlet_count": snmp_inventory.get("snmp_outlet_count", ""),
            "outlet_count_mismatch": "",
            "cli_error": "",
            "http_enabled": "",
            "https_enabled": "",
            "users_csv": "",
            "users": [],
            "snmp_fields": ", ".join(sorted(snmp_inventory.keys())),
            "snmp_filled_fields": ", ".join(sorted(snmp_inventory.keys())),
            "snmp_error": snmp_error,
        }
        for key in ["pdu_name", "pdu_location", "pdu_ip_address", "pdu_netmask", "pdu_gateway", "utc_time_offset", "date_of_manufacture", "firmware_timestamp", "unit_name", "snmp_outlet_count", "switched_outlet_count", "metered_outlet_count", "input_phase_count", "max_external_sensor_count", "connected_external_sensor_count", "rated_voltage", "rated_max_current", "rated_frequency", "rated_power", "orientation", "outlet_layout", "daisy_chain_member_type", "server_count", "load_state", "active_power_watts", "apparent_power_va", "peak_power_watts", "peak_power_timestamp", "peak_power_start_time", "energy_tenths_kwh", "resettable_energy_tenths_kwh", "energy_start_time", "outlets_energy_start_time"]:
            data[key] = snmp_inventory.get(key, "")
        return {"ok": True, "data": data, "legacy": {}, "redfish": {}, "debug_trace": debug_module.snapshot()}
    except Exception as exc:
        clean_error = _short_exception(exc, "SNMP inventory failed")
        logger.error("snmp-only inventory failed for %s: %s", host, clean_error)
        logger.debug("snmp-only inventory traceback for %s", host, exc_info=True)
        return {"ok": False, "requested_host": host, "host": host_ip, "nickname": alias or "", "error": clean_error, "debug_trace": debug_module.snapshot()}

# Gather one host's hardware, firmware, and user inventory without making the caller spelunk three APIs.
def _inventory_one(host: str, g, cfg: AppConfig, args=None) -> Dict[str, Any]:
    if getattr(args, "snmp_only", False):
        return _inventory_snmp_only_one(host, g, cfg, args)
    debug_module = DebugModule(getattr(g, "debug", False))
    g2 = argparse.Namespace(**vars(g))
    g2.host = host
    g2.debug_module = debug_module
    try:
        host_ip, base, user, pw, client, defaults = _config_context(g2, cfg)
        pduid_lookup = cfg.pduid_map().get(host) or cfg.pduid_map().get(str(host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
        pduid = g2.pduid if getattr(g2, "pduid", None) is not None else (pduid_lookup or defaults.pduid)
        auth = HTTPBasicAuth(user, pw)
        try:
            legacy = _payload_dict(_inventory_fetch_legacy_info(client))
        except Exception as exc:
            raise RuntimeError(_short_exception(exc, "legacy inventory failed")) from None
        users = _inventory_extract_usernames(legacy)
        redfish_auto_enabled = False
        rf_root = rf_manager = rf_system = rf_pdu = {}
        try:
            rf_root = _payload_dict(client.rf_get(RF_ROOT, auth))
            rf_manager = _payload_dict(client.rf_get(RF_MANAGER, auth))
            rf_system = _payload_dict(client.rf_get(RF_SYSTEM, auth))
            rf_pdu = _payload_dict(client.rf_get(RF_PDU.format(pduid=pduid), auth))
        except Exception as exc:
            client._dbg(_short_exception(exc, "inventory redfish read failed before auto-enable"))
            try:
                _auto_enable_redfish(client, user, pw)
                redfish_auto_enabled = True
                rf_root = _payload_dict(client.rf_get(RF_ROOT, auth))
                rf_manager = _payload_dict(client.rf_get(RF_MANAGER, auth))
                rf_system = _payload_dict(client.rf_get(RF_SYSTEM, auth))
                rf_pdu = _payload_dict(client.rf_get(RF_PDU.format(pduid=pduid), auth))
            except Exception as exc2:
                client._dbg(_short_exception(exc2, "inventory redfish retry failed"))
        rf_users = _inventory_fetch_redfish_users(client, auth)
        for item in rf_users:
            if item not in users:
                users.append(item)

        # Count outlets with the same readback path used by `list`, then compare optional CLI/legacy counts without crying wolf.
        # Redfish collections sometimes drop an outlet, so the displayed count follows the proven list pipeline first.
        read_status: Dict[int, str] = {}
        cli_status: Dict[int, str] = {}
        cli_error = ""
        cli_versions: Dict[str, str] = {}
        cli_version_error = ""
        read_info: Dict[str, Any] = {"source": "none", "reliable": False, "redfish_auto_enabled": False, "message": ""}
        try:
            read_status, _read_names, _read_powers, _read_pfs, read_info = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
        except Exception as exc:
            cli_error = _short_exception(exc, "inventory readback failed")
            client._dbg(cli_error)
        if not getattr(args, "skip_cli", False):
            cli_versions, cli_version_error = _inventory_fetch_cli_versions(host, g2, cfg)
            if cli_version_error:
                client._dbg(cli_version_error)
        if not getattr(args, "skip_cli", False) and read_info.get("source") != "vendor_cli":
            try:
                cli_status, _cli_names, _cli_powers, _cli_pfs, _cli_details, cli_error = _vendor_cli_fetch_metric_maps(client, host_ip, user, pw, pduid)
            except Exception as exc:
                cli_error = _short_exception(exc, "ssh cli inventory check failed")
                client._dbg(cli_error)
        expected_count = _first_intish(legacy, ["outlet_num", "outletnum", "outlet_count", "outletcount", "num_outlets", "outlets", "outletquantity", "numberofoutlets"])
        readback_count = len(read_status) if read_status else ""
        outlet_mismatch = ""
        if expected_count and read_status and expected_count != len(read_status):
            outlet_mismatch = f"legacy={expected_count} readback={len(read_status)}"
        elif read_status and cli_status and len(read_status) != len(cli_status):
            outlet_mismatch = f"readback={len(read_status)} cli={len(cli_status)}"
        elif expected_count and cli_status and expected_count != len(cli_status):
            outlet_mismatch = f"legacy={expected_count} cli={len(cli_status)}"

        payloads = [cli_versions, legacy, rf_pdu, rf_system, rf_manager, rf_root]
        snmp_inventory: Dict[str, str] = {}
        snmp_error = ""
        snmp_filled: List[str] = []
        snmp_settings = cfg.snmp_settings(g2)
        if snmp_settings.get("fallback", True):
            snmp_inventory, snmp_error = _inventory_fetch_snmp_inventory(host_ip, g2, cfg)
        if snmp_error:
            client._dbg(f"snmp inventory fallback: {snmp_error}")
        base_serial = _first_payload_value(payloads, ["SerialNumber", "serial", "serial_number", "serialnum", "serial_no", "pdu_serial", "pduserial", "DeviceSerialNumber"])
        base_model = _first_payload_value(payloads, ["Model", "model", "ProductName", "product_name", "DeviceModel", "pdu_type", "pdutype"])
        base_firmware = _first_payload_value(payloads, ["fwver", "fw_ver", "firmware", "FirmwareVersion", "firmware_version", "SoftwareVersion", "software_version", "swver", "appver", "version"])
        serial_number = _prefer_inventory_value(base_serial, snmp_inventory, "serial_number", snmp_filled)
        model_value = _prefer_inventory_value(base_model, snmp_inventory, "model", snmp_filled)
        firmware_value = _prefer_inventory_value(base_firmware, snmp_inventory, "firmware_version", snmp_filled)
        mac_eth0_value = _prefer_inventory_value(_first_payload_value(payloads, ["MACAddress", "mac", "mac_eth0", "macaddress", "EthernetMACAddress"]), snmp_inventory, "mac_eth0", snmp_filled)
        pdu_type_value = _prefer_inventory_value(_first_payload_value(payloads, ["pdu_type", "pdutype", "PDUType"]), snmp_inventory, "pdu_type", snmp_filled)
        sensor_count_value = _prefer_inventory_value(_first_payload_value(payloads, ["sensor_num", "sensornum", "sensor_count", "sensorcount"]), snmp_inventory, "connected_external_sensor_count", snmp_filled)
        cb_count_value = _prefer_inventory_value(_first_payload_value(payloads, ["cbnum", "cb_count", "cbcount", "breaker_count", "breakercount"]), snmp_inventory, "cb_count", snmp_filled)
        expected_count_value = expected_count if expected_count is not None else _prefer_inventory_value("", snmp_inventory, "snmp_outlet_count", snmp_filled)
        snmp_expected_count = _first_intish(snmp_inventory, ["snmp_outlet_count"])
        if not outlet_mismatch and expected_count is None and snmp_expected_count and read_status and snmp_expected_count != len(read_status):
            outlet_mismatch = f"snmp={snmp_expected_count} readback={len(read_status)}"
        elif not outlet_mismatch and expected_count is None and snmp_expected_count and cli_status and snmp_expected_count != len(cli_status):
            outlet_mismatch = f"snmp={snmp_expected_count} cli={len(cli_status)}"
        serial_source = "redfish/legacy recursive search" if base_serial else ("snmp:pduNamePlateSerialNumber" if serial_number else "not exposed by configured inventory sources")
        firmware_source = "cli:sys ver" if cli_versions.get("firmware_version") else ("xhrgetuserlist.jsp" if _first_payload_value([legacy], ["fwver", "fw_ver", "firmware", "firmware_version"]) else ("redfish" if _first_payload_value([rf_pdu, rf_system, rf_manager, rf_root], ["FirmwareVersion", "firmware_version", "SoftwareVersion", "software_version", "version"]) else ("snmp:pduNamePlateFirmwareVersion" if snmp_inventory.get("firmware_version") else "")))
        data = {
            "host": host_ip,
            "nickname": cfg.resolve_host_label(host)[1] or "",
            "requested_host": host,
            "base": base,
            "pduid": pduid,
            "redfish_auto_enabled": bool(redfish_auto_enabled or read_info.get("redfish_auto_enabled")),
            "readback_source": read_info.get("source", ""),
            "readback_outlet_count": readback_count,
            "sku": _first_payload_value(payloads, ["SKU", "sku", "PartSKU", "ProductSKU"]),
            "serial_number": serial_number,
            "serial_source": serial_source,
            "firmware_version": firmware_value,
            "boot_loader_version": cli_versions.get("boot_loader_version", ""),
            "language_version": cli_versions.get("language_version", ""),
            "web_version": cli_versions.get("web_version", ""),
            "firmware_source": firmware_source,
            "manufacturer": _first_payload_value(payloads, ["Manufacturer", "manufacturer", "Vendor", "vendor"]) or "nVent Enlogic",
            "model": model_value,
            "part_number": _first_payload_value(payloads, ["PartNumber", "part_number", "partnum", "part_no", "PN"]),
            "asset_tag": _first_payload_value(payloads, ["AssetTag", "asset_tag", "assettag"]),
            "mac_eth0": mac_eth0_value,
            "mac_eth1": _first_payload_value(payloads, ["mac_eth1", "mac2", "Ethernet2MACAddress"]),
            "pdu_type": pdu_type_value,
            "sensor_count": sensor_count_value,
            "cb_count": cb_count_value,
            "pdu_count": _first_payload_value(payloads, ["pdu_num", "pdunum", "pdu_count", "pducount"]),
            "redfish_outlet_count": readback_count if read_info.get("source") == "redfish" else "",
            "cli_outlet_count": len(cli_status) if cli_status else (readback_count if read_info.get("source") == "vendor_cli" else ""),
            "expected_outlet_count": expected_count_value,
            "outlet_count_mismatch": outlet_mismatch,
            "cli_error": "; ".join([x for x in [cli_error, cli_version_error] if x]) or "",
            "http_enabled": _first_payload_value(payloads, ["http", "http_enabled", "HTTPEnabled"]),
            "https_enabled": _first_payload_value(payloads, ["https", "https_enabled", "HTTPSEnabled"]),
            "users_csv": ", ".join(users),
            "users": users,
            "snmp_fields": ", ".join(sorted(snmp_inventory.keys())),
            "snmp_filled_fields": ", ".join(sorted(set(snmp_filled))),
            "snmp_error": snmp_error,
        }
        for key in ["pdu_name", "pdu_location", "pdu_ip_address", "pdu_netmask", "pdu_gateway", "utc_time_offset", "date_of_manufacture", "firmware_timestamp", "unit_name", "snmp_outlet_count", "switched_outlet_count", "metered_outlet_count", "input_phase_count", "max_external_sensor_count", "connected_external_sensor_count", "rated_voltage", "rated_max_current", "rated_frequency", "rated_power", "orientation", "outlet_layout", "daisy_chain_member_type", "server_count", "load_state", "active_power_watts", "apparent_power_va", "peak_power_watts", "peak_power_timestamp", "peak_power_start_time", "energy_tenths_kwh", "resettable_energy_tenths_kwh", "energy_start_time", "outlets_energy_start_time"]:
            data[key] = snmp_inventory.get(key, "")
        return {"ok": True, "data": data, "legacy": legacy, "redfish": {"root": rf_root, "manager": rf_manager, "system": rf_system, "pdu": rf_pdu}, "debug_trace": debug_module.snapshot()}
    except Exception as exc:
        clean_error = _short_exception(exc, "inventory failed")
        logger.error("inventory failed for %s: %s", host, clean_error)
        logger.debug("inventory traceback for %s", host, exc_info=True)
        host_ip, alias = cfg.resolve_host_label(host)
        return {"ok": False, "requested_host": host, "host": host_ip, "nickname": alias or "", "error": clean_error, "debug_trace": debug_module.snapshot()}

# Inventory CSV columns stay separate from outlet/action CSV so audit exports do not get weirdly shaped.
INVENTORY_CSV_HEADER = [
    "index", "date", "time", "host", "nickname", "requested_host", "ok", "sku", "serial_number",
    "firmware_version", "firmware_source", "boot_loader_version", "language_version", "web_version", "serial_source", "manufacturer", "model", "part_number", "asset_tag", "mac_eth0",
    "mac_eth1", "pdu_type", "sensor_count", "cb_count", "pdu_count", "readback_source",
    "readback_outlet_count", "redfish_outlet_count", "cli_outlet_count", "expected_outlet_count",
    "outlet_count_mismatch", "cli_error",
    "http_enabled", "https_enabled", "redfish_auto_enabled", "users_csv",
    "snmp_fields", "snmp_filled_fields", "snmp_error",
    "pdu_name", "pdu_location", "pdu_ip_address", "pdu_netmask", "pdu_gateway",
    "utc_time_offset", "date_of_manufacture", "firmware_timestamp", "unit_name",
    "snmp_outlet_count", "switched_outlet_count", "metered_outlet_count",
    "input_phase_count", "max_external_sensor_count", "connected_external_sensor_count",
    "rated_voltage", "rated_max_current", "rated_frequency", "rated_power",
    "orientation", "outlet_layout", "daisy_chain_member_type", "server_count",
    "load_state", "active_power_watts", "apparent_power_va", "peak_power_watts",
    "peak_power_timestamp", "peak_power_start_time", "energy_tenths_kwh",
    "resettable_energy_tenths_kwh", "energy_start_time", "outlets_energy_start_time",
    "error"
]

# Write multi-host inventory rows to CSV with a stable audit-friendly schema.
def _inventory_write_csv(path: str, results: List[Dict[str, Any]], header_mode: str) -> None:
    target, write_header = _csv_target_for_append(path, INVENTORY_CSV_HEADER, header_mode)
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    date_str, time_str = now_date_time()
    with open(target, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=INVENTORY_CSV_HEADER)
        if write_header:
            writer.writeheader()
        for idx, item in enumerate(results, start=1):
            data = item.get("data", {}) if item.get("ok") else {}
            row = {key: "" for key in INVENTORY_CSV_HEADER}
            row.update({
                "index": idx,
                "date": date_str,
                "time": time_str,
                "host": data.get("host") or item.get("host") or item.get("requested_host") or "",
                "requested_host": data.get("requested_host") or item.get("requested_host") or "",
                "ok": "true" if item.get("ok") else "false",
                "error": item.get("error", ""),
            })
            for key in INVENTORY_CSV_HEADER:
                if key in data:
                    row[key] = data.get(key, "")
            row = _row_with_nickname(row)
            writer.writerow(row)
    logger.info("inventory: wrote %d CSV rows -> %s", len(results), target)

# Write outlet-level SNMP rows to their own CSV so inventory rows do not become a many-headed table monster.
def _snmp_outlet_write_csv(path: str, outlet_results: List[Dict[str, Any]], header_mode: str) -> int:
    target, write_header = _csv_target_for_append(path, SNMP_OUTLET_CSV_HEADER, header_mode)
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    date_str, time_str = now_date_time()
    row_count = 0
    with open(target, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=SNMP_OUTLET_CSV_HEADER)
        if write_header:
            writer.writeheader()
        for item in outlet_results:
            rows = item.get("rows") or []
            if not rows:
                row = {key: "" for key in SNMP_OUTLET_CSV_HEADER}
                row.update({
                    "index": row_count + 1, "date": date_str, "time": time_str,
                    "host": item.get("host", ""), "nickname": item.get("nickname", ""),
                    "requested_host": item.get("requested_host", ""),
                    "ok": "false", "error": item.get("error", ""),
                })
                writer.writerow(_row_with_nickname(row))
                row_count += 1
                continue
            for raw_row in rows:
                row = {key: "" for key in SNMP_OUTLET_CSV_HEADER}
                row.update(raw_row)
                row.update({"index": row_count + 1, "date": date_str, "time": time_str})
                row = _row_with_nickname(row)
                writer.writerow(row)
                row_count += 1
    logger.info("snmp outlets: wrote %d CSV rows -> %s", row_count, target)
    return row_count

# Collect outlet-level SNMP rows across a target list with the same worker behavior inventory uses.
def _collect_snmp_outlets_for_targets(targets: List[str], g, cfg: AppConfig, args) -> List[Dict[str, Any]]:
    worker_count = min(len(targets), max(1, int(g.parallel or 1))) if targets else 0
    progress = ProgressReporter("snmp-outlets", len(targets), enabled=_progress_enabled(args, g, len(targets)), interval=getattr(g, "progress_interval", 0.0))
    results_by_host: Dict[str, Dict[str, Any]] = {}
    if worker_count <= 1:
        for host in targets:
            item = _snmp_outlet_rows_for_host(host, g, cfg)
            results_by_host[host] = item
            progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
    else:
        with ThreadPoolExecutor(max_workers=worker_count) as exe:
            futmap = {exe.submit(_snmp_outlet_rows_for_host, host, g, cfg): host for host in targets}
            for fut in as_completed(futmap):
                host = futmap[fut]
                try:
                    item = fut.result()
                except Exception as exc:
                    host_ip, alias = cfg.resolve_host_label(host)
                    item = {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": host, "error": _short_exception(exc, "SNMP outlet worker failed"), "rows": []}
                results_by_host[host] = item
                progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
    return [results_by_host[h] for h in targets if h in results_by_host]

# Count and print a compact summary for the outlet-level SNMP export.
def _print_snmp_outlet_summary(outlet_results: List[Dict[str, Any]], row_count: int, g=None) -> None:
    hosts = len(outlet_results)
    ok_hosts = sum(1 for item in outlet_results if item.get("ok"))
    failed_hosts = hosts - ok_hosts
    emit_summary_table(g, "SNMP outlet export summary", ["Metric", "Value"], [
        ["Hosts", hosts],
        ["OK hosts", ok_hosts],
        ["Failed hosts", failed_hosts],
        ["Outlet CSV rows", row_count],
    ])
    failures = [[item.get("host") or item.get("requested_host"), item.get("nickname") or "no nick", item.get("error", "")] for item in outlet_results if not item.get("ok")]
    if failures:
        emit_summary_table(g, "SNMP outlet failures", ["Host", "Nickname", "Error"], failures[:10])

SNMP_TEST_CSV_HEADER = ["index", "date", "time", "host", "nickname", "requested_host", "ok", "field_count", "serial_number", "model", "firmware_version", "unit_name", "snmp_outlet_count", "error"]

# Probe one host with a small SNMP get so community/reachability checks are fast and boring.
def _snmp_test_one(target_host: str, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, alias = cfg.resolve_host_label(target_host)
    settings = cfg.snmp_settings(g)
    if settings.get("disabled"):
        return {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "values": {}, "error": "SNMP is disabled by --no-snmp"}
    if not settings.get("community"):
        return {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "values": {}, "error": "SNMP community is not configured"}
    values, error = _snmp_get_inventory_values(host_ip, SNMP_TEST_OIDS, settings)
    return {"ok": bool(values), "host": host_ip, "nickname": alias or "", "requested_host": target_host, "values": values, "error": "" if values else (error or "SNMP returned no probe values")}

# Write SNMP test rows to CSV so a quick community check can be saved before the real inventory slog.
def _snmp_test_write_csv(path: str, results: List[Dict[str, Any]], header_mode: str) -> None:
    target, write_header = _csv_target_for_append(path, SNMP_TEST_CSV_HEADER, header_mode)
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    date_str, time_str = now_date_time()
    with open(target, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=SNMP_TEST_CSV_HEADER)
        if write_header:
            writer.writeheader()
        for idx, item in enumerate(results, start=1):
            values = item.get("values") or {}
            row = {key: "" for key in SNMP_TEST_CSV_HEADER}
            row.update({
                "index": idx, "date": date_str, "time": time_str,
                "host": item.get("host", ""), "nickname": item.get("nickname", ""),
                "requested_host": item.get("requested_host", ""), "ok": "true" if item.get("ok") else "false",
                "field_count": len(values), "serial_number": values.get("serial_number", ""),
                "model": values.get("model", ""), "firmware_version": values.get("firmware_version", ""),
                "unit_name": values.get("unit_name", ""), "snmp_outlet_count": values.get("snmp_outlet_count", ""),
                "error": item.get("error", ""),
            })
            writer.writerow(_row_with_nickname(row))

# Run a lightweight SNMP reachability/community probe across hosts without requiring web credentials.
def run_snmp_test(args, g, cfg: AppConfig) -> int:
    targets = _collect_requested_hosts(g, args)
    if not targets:
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": "missing host: provide --host, --hosts, or --host-file"})
        else:
            print("Error: provide --host, --hosts, or --host-file.")
        return 1
    if getattr(g, "no_snmp", False):
        print("Error: snmp-test conflicts with --no-snmp. This is very committed to not testing SNMP.")
        return 1
    if not cfg.snmp_settings(g).get("community"):
        print("Error: snmp-test requires --snmp-community or [snmp] community in the INI.")
        return 1
    expanded_targets = _expand_host_selectors(targets, cfg)
    deduped = _dedupe_hosts_by_config(targets, cfg)
    worker_count = min(len(deduped), max(1, int(g.parallel or 1))) if deduped else 0
    if not getattr(args, "json", False):
        duplicate_groups = _host_duplicate_groups(targets, cfg)
        plan_rows = [
            ["Raw host selectors", len(targets)],
            ["Expanded host targets", len(expanded_targets)],
            ["Unique resolved hosts", len(deduped)],
            ["Duplicate alias groups", len(duplicate_groups)],
            ["Parallel workers", worker_count],
        ]
        emit_summary_table(g, "SNMP test target plan", ["Metric", "Value"], plan_rows)
        sample_rows = []
        for target in deduped[:3]:
            host_ip, alias = cfg.resolve_host_label(target)
            sample_rows.append([host_ip, alias or "no nick", target])
        if sample_rows:
            emit_summary_table(g, "SNMP test sample targets", ["Host", "Nickname", "Requested"], sample_rows)
    progress = ProgressReporter("snmp-test", len(deduped), enabled=_progress_enabled(args, g, len(deduped)), interval=getattr(g, "progress_interval", 0.0))
    results_by_host: Dict[str, Dict[str, Any]] = {}
    if worker_count <= 1:
        for host in deduped:
            item = _snmp_test_one(host, g, cfg)
            results_by_host[host] = item
            progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
    else:
        with ThreadPoolExecutor(max_workers=worker_count) as exe:
            futmap = {exe.submit(_snmp_test_one, host, g, cfg): host for host in deduped}
            for fut in as_completed(futmap):
                host = futmap[fut]
                try:
                    item = fut.result()
                except Exception as exc:
                    host_ip, alias = cfg.resolve_host_label(host)
                    item = classify_exception(exc, "SNMP test worker failed", host=host_ip, nickname=alias or "", requested_host=host)
                    item["values"] = {}
                results_by_host[host] = item
                progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
    results = [results_by_host[h] for h in deduped if h in results_by_host]
    overall_ok = all(item.get("ok") for item in results)
    if getattr(args, "csv", None):
        _snmp_test_write_csv(args.csv, results, getattr(args, "csv_header", "auto"))
    if getattr(args, "json", False):
        emit_json({"ok": overall_ok, "exit_code": exit_code_for_results(results), "summary": summarize_results(results), "results": results})
    else:
        rows = []
        failures = []
        for item in results:
            values = item.get("values") or {}
            rows.append([item.get("host"), item.get("nickname") or "no nick", "yes" if item.get("ok") else "no", len(values), values.get("serial_number", ""), values.get("model", ""), values.get("firmware_version", ""), values.get("snmp_outlet_count", ""), item.get("error", "")])
            if not item.get("ok"):
                failures.append([item.get("host"), item.get("nickname") or "no nick", item.get("error", "")])
        emit_summary_table(g, "SNMP test results", ["Host", "Nickname", "OK", "Fields", "Serial", "Model", "Firmware", "Outlets", "Error"], rows)
        emit_summary_table(g, "SNMP test summary", ["Metric", "Value"], [["Hosts", len(results)], ["OK", sum(1 for r in results if r.get("ok"))], ["Failed", sum(1 for r in results if not r.get("ok"))]])
        if failures:
            emit_summary_table(g, "SNMP test failures", ["Host", "Nickname", "Error"], failures[:10])
        if getattr(args, "csv", None):
            print(f"SNMP test CSV written: {args.csv}")
    return exit_code_for_results(results)

# Count useful summary values at the end of the inventory run.
def _inventory_build_summary(results: List[Dict[str, Any]]) -> List[List[Any]]:
    total = len(results)
    ok_count = sum(1 for item in results if item.get("ok"))
    failed = total - ok_count
    data_rows = [item.get("data", {}) for item in results if item.get("ok")]
    firmware_blank = sum(1 for data in data_rows if not data.get("firmware_version"))
    serial_blank = sum(1 for data in data_rows if not data.get("serial_number"))
    auto_redfish = sum(1 for data in data_rows if data.get("redfish_auto_enabled"))
    snmp_filled = sum(1 for data in data_rows if data.get("snmp_filled_fields"))
    cli_checked = sum(1 for data in data_rows if data.get("cli_outlet_count") not in ("", None, 0))
    outlet_mismatch = sum(1 for data in data_rows if data.get("outlet_count_mismatch"))
    cli_errors = sum(1 for data in data_rows if data.get("cli_error"))
    firmware_versions: Dict[str, int] = {}
    models: Dict[str, int] = {}
    for data in data_rows:
        fw = str(data.get("firmware_version") or "blank")
        model = str(data.get("model") or "blank")
        firmware_versions[fw] = firmware_versions.get(fw, 0) + 1
        models[model] = models.get(model, 0) + 1
    fw_text = ", ".join(f"{k}: {v}" for k, v in sorted(firmware_versions.items())) or "none"
    model_text = ", ".join(f"{k}: {v}" for k, v in sorted(models.items())) or "none"
    return [
        ["Total hosts", total],
        ["OK", ok_count],
        ["Failed", failed],
        ["Firmware versions", fw_text],
        ["Models", model_text],
        ["Missing firmware", firmware_blank],
        ["Missing serial", serial_blank],
        ["Rows filled by SNMP", snmp_filled],
        ["CLI outlet checks", cli_checked],
        ["CLI errors", cli_errors],
        ["Outlet count mismatches", outlet_mismatch],
        ["Redfish enabled during run", auto_redfish],
    ]

# Print inventory results in a way a human can scan without needing a decoder ring.
def _print_inventory_results(results: List[Dict[str, Any]], g=None) -> None:
    table_rows = []
    detail_rows = []
    note_rows = []
    for item in results:
        if not item.get("ok"):
            host = item.get("host") or item.get("requested_host") or ""
            table_rows.append([host, "no", "", "", "", "", "", "", "", item.get("error", "unknown")])
            note_rows.append([host, "ERROR", item.get("error", "unknown")])
            continue
        data = item.get("data", {})
        outlet_count = data.get("readback_outlet_count") or data.get("cli_outlet_count") or data.get("redfish_outlet_count") or data.get("expected_outlet_count") or ""
        outlet_sources = []
        if data.get("readback_outlet_count") not in ("", None):
            outlet_sources.append(f"{data.get('readback_source') or 'readback'}={data.get('readback_outlet_count')}")
        elif data.get("redfish_outlet_count") not in ("", None):
            outlet_sources.append(f"rf={data.get('redfish_outlet_count')}")
        if data.get("cli_outlet_count") not in ("", None) and data.get("cli_outlet_count") != data.get("readback_outlet_count"):
            outlet_sources.append(f"cli={data.get('cli_outlet_count')}")
        if data.get("expected_outlet_count") not in ("", None):
            outlet_sources.append(f"exp={data.get('expected_outlet_count')}")
        notes = []
        if data.get("outlet_count_mismatch"):
            notes.append(f"outlet mismatch {data.get('outlet_count_mismatch')}")
        if data.get("cli_error") and not data.get("readback_outlet_count"):
            notes.append(data.get("cli_error"))
        elif data.get("cli_error"):
            notes.append(f"cli cross-check skipped/failed: {data.get('cli_error')}")
        # Redfish is intentionally left enabled after recovery; do not turn that into a warning note.
        table_rows.append([
            data.get("host", ""), "yes", data.get("firmware_version", ""), data.get("serial_number", ""),
            data.get("model", ""), data.get("sku", ""), outlet_count, "; ".join(outlet_sources),
            data.get("users_csv", ""), "; ".join(notes)
        ])
        for key in ["sku", "serial_number", "serial_source", "firmware_version", "firmware_source", "boot_loader_version", "language_version", "web_version", "manufacturer", "model", "part_number", "asset_tag", "mac_eth0", "mac_eth1", "pdu_type", "sensor_count", "cb_count", "pdu_count", "readback_source", "readback_outlet_count", "redfish_outlet_count", "cli_outlet_count", "expected_outlet_count", "outlet_count_mismatch", "cli_error", "http_enabled", "https_enabled", "redfish_auto_enabled", "users_csv", "snmp_fields", "snmp_filled_fields", "snmp_error", "pdu_name", "pdu_location", "pdu_ip_address", "pdu_netmask", "pdu_gateway", "utc_time_offset", "date_of_manufacture", "firmware_timestamp", "unit_name", "snmp_outlet_count", "switched_outlet_count", "metered_outlet_count", "input_phase_count", "max_external_sensor_count", "connected_external_sensor_count", "rated_voltage", "rated_max_current", "rated_frequency", "rated_power", "orientation", "outlet_layout", "daisy_chain_member_type", "server_count", "load_state", "active_power_watts", "apparent_power_va", "peak_power_watts", "peak_power_timestamp", "peak_power_start_time", "energy_tenths_kwh", "resettable_energy_tenths_kwh", "energy_start_time", "outlets_energy_start_time"]:
            detail_rows.append([data.get("host", ""), key, data.get(key, "")])
        if notes:
            note_level = "ERROR" if data.get("outlet_count_mismatch") else "WARN"
            note_rows.append([data.get("host", ""), note_level, "; ".join(notes)])
    if table_rows:
        print_ascii_table("Inventory table", ["Host", "OK", "Firmware", "Serial", "Model", "SKU", "Outlets", "Outlet Sources", "Users", "Notes"], table_rows)
    if detail_rows:
        print_ascii_table("Inventory details", ["Host", "Field", "Value"], detail_rows)
    if note_rows:
        print_ascii_table("Inventory notes", ["Host", "Level", "Message"], note_rows)
    emit_summary_table(g, "Inventory run summary", ["Metric", "Value"], _inventory_build_summary(results))

# Run one inventory unit and return its checkpoint key with the collected row.
# Keeping this tiny wrapper separate lets the ThreadPoolExecutor hand results back cleanly.
def _inventory_worker(key: str, host: str, args, g, cfg: AppConfig) -> Tuple[str, Dict[str, Any]]:
    return key, _inventory_one(host, g, cfg, args)

# Run the inventory dump so firmware, serials, and outlet counts stop wandering around unsupervised like tiny rack goblins.
def run_inventory(args, g, cfg: AppConfig) -> int:
    targets: List[str] = []
    if getattr(g, "host", None):
        targets.append(g.host)
    if getattr(args, "hosts", None):
        targets.extend(args.hosts)
    if getattr(args, "host_file", None):
        targets.extend(_load_hosts_from_file(args.host_file))
    if not targets:
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": "missing host: provide --host, --hosts, or --host-file"})
        else:
            print("Error: provide --host, --hosts, or --host-file.")
            _print_examples_for("inventory", g.host)
        return 1
    if getattr(args, "csv_only", False) and not getattr(args, "csv", None):
        print("Error: --csv-only requires --csv because otherwise it is just aggressively quiet nonsense.")
        return 1
    if getattr(args, "snmp_only", False) and getattr(g, "no_snmp", False):
        print("Error: inventory --snmp-only conflicts with --no-snmp. The PDU cannot both speak SNMP and be forbidden to speak SNMP, despite firmware's clear interest in paradox.")
        return 1
    if getattr(args, "snmp_only", False) and not cfg.snmp_settings(g).get("community"):
        print("Error: inventory --snmp-only requires --snmp-community or [snmp] community in the INI.")
        return 1
    if getattr(args, "snmp_outlets_csv", None) and getattr(g, "no_snmp", False):
        print("Error: inventory --snmp-outlets-csv conflicts with --no-snmp.")
        return 1
    if getattr(args, "snmp_outlets_csv", None) and not cfg.snmp_settings(g).get("community"):
        print("Error: inventory --snmp-outlets-csv requires --snmp-community or [snmp] community in the INI.")
        return 1
    expanded_targets = _expand_host_selectors(targets, cfg)
    deduped = _dedupe_hosts_by_config(targets, cfg)
    unit_keys = [f"inventory|{host}" for host in deduped]
    checkpoint = CheckpointManager("inventory", unit_keys, args, g)
    saved_results = [_strip_checkpoint_marks(r) for r in checkpoint.saved_records() if isinstance(r, dict)]
    pending = [(key, host) for key, host in zip(unit_keys, deduped) if not checkpoint.should_skip(key)]
    worker_count = min(len(pending), max(1, int(g.parallel or 1))) if pending else 0
    if not getattr(args, "json", False) and not getattr(args, "csv_only", False):
        duplicate_groups = _host_duplicate_groups(targets, cfg)
        sample_rows = []
        for target in deduped[:3]:
            host_ip, alias = cfg.resolve_host_label(target)
            sample_rows.append([host_ip, alias or "no nick", target])
        plan_rows = [
            ["Mode", "SNMP only" if getattr(args, "snmp_only", False) else "full inventory"],
            ["Raw host selectors", len(targets)],
            ["Expanded host targets", len(expanded_targets)],
            ["Unique resolved hosts", len(deduped)],
            ["Duplicate alias groups", len(duplicate_groups)],
            ["Pending hosts", len(pending)],
            ["Parallel workers", worker_count],
            ["SNMP outlet CSV", getattr(args, "snmp_outlets_csv", "") or "disabled"],
        ]
        emit_summary_table(g, "Inventory target plan", ["Metric", "Value"], plan_rows)
        if sample_rows:
            emit_summary_table(g, "Inventory sample targets", ["Host", "Nickname", "Requested"], sample_rows)
    progress = ProgressReporter("inventory", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    result_by_key: Dict[str, Dict[str, Any]] = {str(r.get("__checkpoint_key", "")): r for r in saved_results if isinstance(r, dict) and r.get("__checkpoint_key")}
    loose_saved = [r for r in saved_results if not (isinstance(r, dict) and r.get("__checkpoint_key"))]
    try:
        if worker_count <= 1:
            for key, host in pending:
                item = _inventory_one(host, g, cfg, args)
                result_by_key[key] = item
                checkpoint.mark_done(key, item)
                progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
        else:
            with ThreadPoolExecutor(max_workers=worker_count) as exe:
                futmap = {exe.submit(_inventory_worker, key, host, args, g, cfg): (key, host) for key, host in pending}
                for fut in as_completed(futmap):
                    key, host = futmap[fut]
                    try:
                        done_key, item = fut.result()
                    except Exception as exc:
                        host_ip, alias = cfg.resolve_host_label(host)
                        item = classify_exception(exc, "inventory worker failed", requested_host=host, host=host_ip, nickname=alias or "")
                        done_key = key
                    result_by_key[done_key] = item
                    checkpoint.mark_done(done_key, item)
                    progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or host}")
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    results = loose_saved + [result_by_key[k] for k in unit_keys if k in result_by_key]
    results = [_strip_checkpoint_marks(r) for r in results]
    checkpoint.finish()
    overall_ok = all(item.get("ok") for item in results)
    if getattr(args, "csv", None):
        try:
            _inventory_write_csv(args.csv, results, getattr(args, "csv_header", "auto"))
        except Exception as exc:
            if getattr(args, "json", False):
                emit_json({"ok": False, "error": f"csv write failed: {exc}", "results": results})
                return 2
            print(f"Error: CSV write failed: {exc}")
            return 2
    outlet_results: List[Dict[str, Any]] = []
    outlet_row_count = 0
    if getattr(args, "snmp_outlets_csv", None):
        try:
            outlet_results = _collect_snmp_outlets_for_targets(deduped, g, cfg, args)
            outlet_row_count = _snmp_outlet_write_csv(args.snmp_outlets_csv, outlet_results, getattr(args, "csv_header", "auto"))
        except Exception as exc:
            if getattr(args, "json", False):
                emit_json({"ok": False, "error": f"SNMP outlet CSV write failed: {exc}", "results": results})
                return 2
            print(f"Error: SNMP outlet CSV write failed: {exc}")
            return 2
    if getattr(args, "json", False):
        payload = {"ok": overall_ok, "exit_code": exit_code_for_results(results), "summary": summarize_results(results), "results": results}
        if getattr(args, "snmp_outlets_csv", None):
            payload["snmp_outlets_csv"] = args.snmp_outlets_csv
            payload["snmp_outlet_summary"] = {"hosts": len(outlet_results), "rows": outlet_row_count, "ok_hosts": sum(1 for item in outlet_results if item.get("ok"))}
        emit_json(payload)
    elif getattr(args, "csv_only", False):
        pass
    elif getattr(args, "summary_only", False):
        emit_summary_table(g, "Inventory run summary", ["Metric", "Value"], _inventory_build_summary(results))
        if getattr(args, "snmp_outlets_csv", None):
            _print_snmp_outlet_summary(outlet_results, outlet_row_count, g)
            print(f"SNMP outlet CSV written: {args.snmp_outlets_csv}")
        if getattr(args, "csv", None):
            print(f"Inventory CSV written: {args.csv}")
    else:
        _print_inventory_results(results, g)
        if getattr(args, "snmp_outlets_csv", None):
            _print_snmp_outlet_summary(outlet_results, outlet_row_count, g)
            print(f"SNMP outlet CSV written: {args.snmp_outlets_csv}")
        if getattr(args, "csv", None):
            print(f"Inventory CSV written: {args.csv}")
    logger.info("inventory: hosts=%d ok=%s", len(results), overall_ok)
    return exit_code_for_results(results)

# Run the config action so first-time PDU setup stops meaning a pile of hand-written curl commands.
def run_config(args, g, cfg: AppConfig) -> int:
    try:
        targets = _collect_config_targets(args, g, cfg)
    except Exception as exc:
        err = classify_exception(exc, "config")
        if getattr(args, "json", False):
            emit_json({"ok": False, "exit_code": exit_code_for_result(err), "summary": summarize_results([err]), "results": [err]})
        else:
            print(f"Error: {exc}")
            _print_examples_for("config", g.host)
        return exit_code_for_result(err)
    results: List[Dict[str, Any]] = []
    for target_host, row in targets:
        effective_args = _apply_config_row_overrides(args, row) if row else args
        results.append(_run_config_one(effective_args, g, cfg, target_host))
    rc = exit_code_for_results(results)
    overall_ok = rc == EXIT_OK
    if getattr(args, "json", False):
        emit_json({"ok": overall_ok, "category": getattr(args, "config_action", "config"), "exit_code": rc, "summary": summarize_results(results), "results": results})
    else:
        _print_config_results(f"Config {getattr(args, 'config_action', 'config')}", results)
        emit_run_summary(g, "Config run summary", results)
        if getattr(g, "debug", False):
            _print_debug_payloads("Config debug", results)
    logger.info("config: category=%s hosts=%d rc=%s", getattr(args, "config_action", "config"), len(results), rc)
    return rc




# Map friendly log kinds to remote files for the SSH/SCP log helpers.
_LOG_KIND_REMOTE_PATHS = {
    "event": "/system/log/eventlog.txt",
    "audit": "/system/log/auditlog.txt",
    "application": "/system/log/applog.txt",
    "data": "/system/log/datalog.txt",
}

# Keep _clean_cli_output fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _clean_cli_output(text: str, command: str) -> str:
    text = _strip_ansi((text or "").replace("\r", ""))
    lines = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s == command.strip():
            continue
        if re.match(r"^EN[0-9.]*>\s*$", s):
            continue
        lines.append(raw.rstrip())
    return "\n".join(lines).strip()

# Keep _resolve_action_hosts fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _resolve_action_hosts(g, args, cfg: AppConfig) -> List[str]:
    return _dedupe_hosts_by_config(_collect_requested_hosts(g, args), cfg)

# Keep _run_ssh_cli_command fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
# Run several EN2.0 SSH CLI commands through one login so bulk outlet work does not reconnect 48 times like a caffeinated fool.
# Each command gets its own cleaned output, which keeps poweronstate batches debuggable without making SSH do cardio.
def _run_ssh_cli_commands(target_host: str, g, cfg: AppConfig, commands: List[str]) -> Dict[str, Any]:
    if pexpect is None:
        raise RuntimeError('pexpect is required for SSH CLI commands but is not installed')
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError('provide --user/--password or add [auth] to config')
    host_ip, alias = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    timeout = float(g.timeout if g.timeout is not None else defaults.timeout)
    ssh_args = ['-o','StrictHostKeyChecking=no','-o','UserKnownHostsFile=/dev/null','-o','LogLevel=ERROR','-o',f'ConnectTimeout={max(5, int(timeout))}',f'{user}@{host_ip}']
    trace_event("ssh spawn", "ssh " + " ".join(ssh_args[:-1]) + " " + ssh_args[-1], level=1)
    child = pexpect.spawn('ssh', ssh_args, encoding='utf-8', timeout=max(15.0, timeout), codec_errors='ignore')
    transcript_parts: List[str] = []
    prompt_re = r'EN[0-9.]*>\s*'
    logged_in = False
    outputs: List[Dict[str, Any]] = []
    try:
        for _ in range(12):
            idx = child.expect([r'(?i)are you sure you want to continue connecting', r'(?i)password:', prompt_re, pexpect.EOF, pexpect.TIMEOUT])
            transcript_parts.append(child.before or '')
            if idx == 0:
                cli_transcript_event('send', 'yes')
                child.sendline('yes')
            elif idx == 1:
                cli_transcript_event('send', '<password>')
                child.sendline(pw)
            elif idx == 2:
                logged_in = True
                break
            elif idx == 3:
                break
            else:
                raise RuntimeError(f'SSH login timed out before prompt for {host_ip}')
        if not logged_in:
            raise RuntimeError(f'Failed to reach EN2.0 prompt on {host_ip}')
        safe_commands: List[str] = []
        for command in commands:
            safe_command = _redact_cli_command_text(command)
            safe_commands.append(safe_command)
            trace_event("cli command", f"{host_ip}: {safe_command}", level=1)
            cli_transcript_event('send', safe_command)
            child.sendline(command)
            idx = child.expect([prompt_re, pexpect.EOF, pexpect.TIMEOUT])
            raw = child.before or ''
            transcript_parts.append(_redact_trace_text(raw))
            cli_transcript_event('recv', raw)
            if idx == 2:
                raise RuntimeError(f'CLI command timed out on {host_ip}: {safe_command}')
            outputs.append({"command": safe_command, "ok": idx in (0, 1), "output": _clean_cli_output(raw, command)})
        transcript = _strip_ansi(''.join(transcript_parts)).strip()
        if getattr(g, 'debug', False) or getattr(g, 'verbose', 0):
            trace_event("cli transcript", f"host={host_ip} commands={len(commands)}\n{transcript}", level=2)
        return {"ok": True, "requested_host": target_host, "host": host_ip, "nickname": alias or "", "alias": alias, "commands": safe_commands, "outputs": outputs, "transcript": transcript}
    finally:
        try:
            child.sendline('exit')
        except Exception:
            pass
        try:
            child.close(force=True)
        except Exception:
            pass

# Run one EN2.0 SSH CLI command and return the older single-command shape for existing callers.
# This wrapper keeps the old API stable while the bulk helper does the heavy lifting behind the curtain.
def _run_ssh_cli_command(target_host: str, g, cfg: AppConfig, command: str) -> Dict[str, Any]:
    result = _run_ssh_cli_commands(target_host, g, cfg, [command])
    first = result.get("outputs", [{}])[0]
    return {"ok": result.get("ok"), "requested_host": result.get("requested_host"), "host": result.get("host"), "nickname": result.get("nickname", ""), "alias": result.get("alias"), "command": _redact_cli_command_text(command), "output": first.get("output", ""), "transcript": result.get("transcript", "")}
# Fetch a remote PDU log file through SCP and read it back as local text.
# Temporary files get cleaned up so we do not leave breadcrumb confetti all over /tmp.
def _scp_fetch_remote_text(target_host: str, g, cfg: AppConfig, remote_path: str) -> Dict[str, Any]:
    if pexpect is None:
        raise RuntimeError('pexpect is required for SCP log fetch but is not installed')
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError('provide --user/--password or add [auth] to config')
    host_ip, alias = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    timeout = float(g.timeout if g.timeout is not None else defaults.timeout)
    fd, tmp_path = tempfile.mkstemp(prefix='encli_log_', suffix='.txt')
    os.close(fd)
    scp_args = ['-q','-O','-o','StrictHostKeyChecking=no','-o','UserKnownHostsFile=/dev/null','-o','LogLevel=ERROR','-o',f'ConnectTimeout={max(5, int(timeout))}',f'{user}@{host_ip}:{remote_path}',tmp_path]
    trace_event("scp spawn", "scp " + " ".join(scp_args), level=1)
    child = pexpect.spawn('scp', scp_args, encoding='utf-8', timeout=max(20.0, timeout), codec_errors='ignore')
    transcript_parts = []
    try:
        while True:
            idx = child.expect([r'(?i)are you sure you want to continue connecting', r'(?i)password:', pexpect.EOF, pexpect.TIMEOUT])
            transcript_parts.append(child.before or '')
            if idx == 0:
                cli_transcript_event('send', 'yes')
                child.sendline('yes')
            elif idx == 1:
                cli_transcript_event('send', '<password>')
                child.sendline(pw)
            elif idx == 2:
                break
            else:
                raise RuntimeError(f'SCP timed out for {host_ip}:{remote_path}')
        text = pathlib.Path(tmp_path).read_text(encoding='utf-8', errors='replace') if os.path.exists(tmp_path) else ''
        transcript = _strip_ansi(''.join(transcript_parts)).strip()
        if getattr(g, 'debug', False) or getattr(g, 'verbose', 0):
            trace_event("scp transcript", f"host={host_ip} path={remote_path}\n{transcript}", level=2)
        return {"ok": True, "requested_host": target_host, "host": host_ip, "nickname": alias or "", "alias": alias, "remote_path": remote_path, "text": text, "transcript": transcript}
    finally:
        try:
            child.close(force=True)
        except Exception:
            pass
        try:
            os.unlink(tmp_path)
        except Exception:
            pass

# Keep _parse_cli_keyvals fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _parse_cli_keyvals(text: str) -> Dict[str, str]:
    out = {}
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line.upper() == 'SUCCESS':
            continue
        m = re.match(r'^([^:=]+?)\s*[:=]\s*(.*?)\s*$', line)
        if m:
            out[m.group(1).strip()] = m.group(2).strip()
    return out

# Keep _parse_user_list fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _parse_user_list(text: str) -> List[Dict[str, str]]:
    rows = []
    for raw in (text or '').splitlines():
        line = ' '.join(raw.split())
        if not line or line.upper() == 'SUCCESS' or set(line) <= {'='}:
            continue
        low = line.lower()
        if low.startswith('usr role') or low.startswith('username'):
            continue
        parts = line.split()
        if not parts:
            continue
        username = parts[0]
        role_id = parts[-1] if parts[-1].isdigit() else ''
        privilege = ' '.join(parts[1:-1] if role_id else parts[1:])
        if username and username.lower() not in {'usr', 'role', 'privilege'}:
            rows.append({'username': username, 'privilege': privilege or '', 'role_id': role_id})
    return rows

# Keep _parse_role_list fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _parse_role_list(text: str) -> List[Dict[str, str]]:
    rows = []
    for raw in (text or '').splitlines():
        line = ' '.join(raw.split())
        if not line or line.upper() == 'SUCCESS' or set(line) <= {'='}:
            continue
        low = line.lower()
        if low.startswith('role') or low.startswith('privilege') or low.startswith('description'):
            continue
        parts = line.split()
        if len(parts) >= 1:
            name = parts[0]
            admin_required = ''
            description = ' '.join(parts[1:])
            if parts[-1].lower() in ('yes', 'no'):
                admin_required = parts[-1].lower()
                description = ' '.join(parts[1:-1])
            rows.append({'role_name': name, 'admin_required': admin_required, 'description': description})
    return rows

# Keep _normalize_log_line fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _normalize_log_line(line: str) -> str:
    line = _strip_ansi(line or '').strip()
    line = re.sub(r'^\[[^\]]+\]\s*', '', line)
    line = re.sub(r'^\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[,\.]\d+)?\s*', '', line)
    line = re.sub(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', '<ip>', line)
    line = re.sub(r'\b[0-9a-fA-F]{8,}\b', '<hex>', line)
    line = re.sub(r'\s+', ' ', line)
    return line.strip()

# Keep _classify_log_line fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _classify_log_line(line: str) -> str:
    s = (line or '').lower()
    if re.search(r'\b(error|failed|failure|critical|panic|exception|denied|unauthorized|alarm|fault)\b', s):
        return 'error'
    if re.search(r'\b(warn|warning|retry|timeout|timed out|blocked|reboot required|invalid)\b', s):
        return 'warning'
    return 'info'

# Keep _load_log_text_for_host fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _load_log_text_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    if getattr(args, 'local_file', None):
        text = pathlib.Path(args.local_file).read_text(encoding='utf-8', errors='replace')
        host_ip, alias = cfg.resolve_host_label(target_host)
        return {'ok': True, 'requested_host': target_host, 'host': host_ip, 'alias': alias, 'remote_path': args.local_file, 'text': text, 'source': 'local'}
    remote_path = getattr(args, 'remote_path', None) or _LOG_KIND_REMOTE_PATHS.get(getattr(args, 'kind', 'event'), _LOG_KIND_REMOTE_PATHS['event'])
    data = _scp_fetch_remote_text(target_host, g, cfg, remote_path)
    data['source'] = 'remote'
    return data

# Keep _summarize_log_text fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _summarize_log_text(text: str, top: int = 20) -> Dict[str, Any]:
    lines = [ln.rstrip() for ln in (text or '').splitlines() if ln.strip()]
    counts = {'error': 0, 'warning': 0, 'info': 0}
    from collections import Counter
    recurrent = Counter()
    errors = Counter()
    for line in lines:
        sev = _classify_log_line(line)
        counts[sev] += 1
        norm = _normalize_log_line(line)
        if norm:
            recurrent[norm] += 1
            if sev in ('error', 'warning'):
                errors[norm] += 1
    return {'line_count': len(lines), 'severity': counts, 'top_messages': recurrent.most_common(max(1, top)), 'top_errors': errors.most_common(max(1, top))}

# Keep _user_cli_command fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _user_cli_command(args) -> str:
    sub = args.user_action
    if sub == 'list':
        return 'usr list'
    if sub == 'current':
        return 'usr login'
    if sub == 'unlock':
        if not args.username:
            raise RuntimeError('--username is required for user unlock')
        return f'usr unlock {args.username}'
    if sub in ('add', 'edit'):
        if not all([args.username, args.password_new, args.confirm_password, args.role]):
            raise RuntimeError('--username, --password-new, --confirm-password, and --role are required for user add/edit')
        return f'usr options non-interactive {sub} {args.username} {args.password_new} {args.confirm_password} {args.role}'
    if sub == 'delete':
        if not args.username:
            raise RuntimeError('--username is required for user delete')
        return f'usr options non-interactive del {args.username}'
    if sub == 'roles':
        return 'usr rolelist'
    if sub in ('role-add', 'role-edit'):
        op = 'add' if sub == 'role-add' else 'edit'
        if not args.role_name:
            raise RuntimeError('--role-name is required for role add/edit')
        if args.admin_required is None:
            raise RuntimeError('--admin-required is required for role add/edit')
        yn = 'yes' if args.admin_required else 'no'
        desc = args.description or ''
        return f'usr roleoptions non-interactive {op} {args.role_name} {yn} {desc}'.strip()
    if sub == 'role-delete':
        if not args.role_name:
            raise RuntimeError('--role-name is required for role delete')
        return f'usr roleoptions non-interactive del {args.role_name}'
    if sub == 'session-get':
        return 'usr sessionmgmt non-interactive get'
    if sub == 'session-set':
        if args.allow_retries is None or args.retries_allowed is None or args.session_timeout is None or args.lockout_time is None:
            raise RuntimeError('--allow-retries, --retries-allowed, --session-timeout, and --lockout-time are required for user session-set')
        yn = 'yes' if args.allow_retries else 'no'
        return f'usr sessionmgmt non-interactive set {yn} {args.retries_allowed} {args.session_timeout} {args.lockout_time}'
    if sub == 'pwdpolicy-get':
        return 'usr pwdpolicy non-interactive get'
    if sub == 'pwdpolicy-set':
        required = [args.aging, args.min_len, args.max_len, args.require_lower, args.require_upper, args.require_numeric, args.require_special]
        if any(v is None for v in required):
            raise RuntimeError('--aging, --min-len, --max-len, --require-lower, --require-upper, --require-numeric, and --require-special are required for user pwdpolicy-set')
        return f"usr pwdpolicy non-interactive set {args.aging} {args.min_len} {args.max_len} {'yes' if args.require_lower else 'no'} {'yes' if args.require_upper else 'no'} {'yes' if args.require_numeric else 'no'} {'yes' if args.require_special else 'no'}"
    raise RuntimeError(f'Unsupported user subcommand: {sub}')


# Redact a password for output so the table is useful without becoming a credential leak wearing tap shoes.
# The length hint helps identify which secret was tested without spraying the actual secret into chat/log archaeology.
def _redact_password(secret: str, show: bool = False) -> str:
    if show:
        return str(secret)
    text = str(secret or "")
    if not text:
        return ""
    return f"<redacted:{len(text)} chars>"

# Parse one credential token from CLI/file input, accepting user:pass or user,password so humans can be slightly human.
# We split only once because passwords enjoy containing punctuation like tiny gremlins with keyboard access.
def _parse_credential_token(token: str) -> Tuple[str, str]:
    raw = str(token or "").strip()
    if not raw or raw.startswith("#"):
        raise ValueError("empty credential token")
    if "," in raw:
        user, password = raw.split(",", 1)
    elif ":" in raw:
        user, password = raw.split(":", 1)
    else:
        raise ValueError("credential must be username:password or username,password")
    user = user.strip()
    password = password.strip()
    if not user:
        raise ValueError("credential username cannot be blank")
    return user, password

# Load credential pairs from a small text/CSV-ish file because pasting secrets into shell history is a classic own-goal.
# Lines can be username:password or username,password; blank lines and # comments get ignored like they deserve.
def _load_credential_file(path: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            try:
                pairs.append(_parse_credential_token(text))
            except Exception as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    return pairs

# Build the credential matrix in one place so the command can accept pairs, files, or user/password cross-products.
# Dedupe while preserving order, because testing the same bad password twice is performance art, not diagnostics.
def _credential_pairs_from_args(args, g, cfg: AppConfig) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for token in getattr(args, "credential", None) or []:
        pairs.append(_parse_credential_token(token))
    if getattr(args, "credential_file", None):
        pairs.extend(_load_credential_file(args.credential_file))
    users = getattr(args, "users", None) or []
    passwords = getattr(args, "passwords", None) or []
    if users or passwords:
        if not users or not passwords:
            raise ValueError("--users and --passwords must be used together")
        for user in users:
            for password in passwords:
                pairs.append((str(user), str(password)))
    if not pairs:
        user, password = cfg.get_auth(getattr(g, "user", None), getattr(g, "password", None))
        if user and password:
            pairs.append((user, password))
    deduped: List[Tuple[str, str]] = []
    seen = set()
    for user, password in pairs:
        key = (user, password)
        if key not in seen:
            seen.add(key)
            deduped.append(key)
    if not deduped:
        raise ValueError("provide --credential, --credential-file, --users/--passwords, or global --user/--password")
    return deduped

# Detect common login failure shapes so credential-test can say “max sessions” instead of vague sadness.
# Firmware messages vary, so this checks status code plus body text without pretending the vendor is consistent.
def _credential_failure_kind(status_code: Optional[int], body: Any, exc: Optional[BaseException] = None) -> str:
    text = _cell_text(body, 500).lower()
    if exc is not None:
        exc_status, exc_body = _exception_http_payload(exc)
        if _is_max_sessions_response(exc_status or status_code, exc_body or body, login_endpoint=True) or _is_max_sessions_exception(exc):
            return "max_sessions"
        raw = str(exc).lower()
        if any(word in raw for word in ("timed out", "timeout", "refused", "unreachable", "name or service", "no route", "network is unreachable")):
            return "unreachable"
        return "error"
    if _is_max_sessions_response(status_code, body, login_endpoint=True):
        return "max_sessions"
    if "max" in text and "session" in text:
        return "max_sessions"
    if status_code in (429, 503) and "session" in text:
        return "max_sessions"
    if status_code in (401, 403):
        return "auth_failed"
    if status_code and status_code >= 500:
        return "http_server_error"
    if status_code and status_code >= 400:
        return "http_client_error"
    return "login_failed"

# Clean up a successful legacy login so credential tests do not fill the PDU session table like a junk drawer.
# This uses the same Redfish session delete helper as the session command because the legacy cookie works as the token.
def _credential_cleanup_legacy_session(client: PDUClient, username: str, password: str, cookie: Optional[int], keep_verified: bool = False) -> Dict[str, Any]:
    if keep_verified:
        return {"attempted": False, "deleted": False, "reason": "kept_by_request"}
    if cookie in (None, ""):
        return {"attempted": False, "deleted": False, "reason": "no_cookie"}
    try:
        return _cleanup_current_session(client, username, password, int(cookie))
    except Exception as exc:
        return {"attempted": True, "deleted": False, "error": str(exc)}

# Try the vendor legacy web login endpoint without touching the session cache, because this is a test, not a squatter.
# Return rich status info so failed auth, HTTP errors, max sessions, and cleanup failures do not all wear the same sad hat.
def _credential_test_legacy(target_host: str, username: str, password: str, g, cfg: AppConfig, keep_verified_session: bool = False) -> Dict[str, Any]:
    host_ip, _ = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    scheme = "http" if (g.http if g.http is not None else defaults.http) else "https"
    base = f"{scheme}://{host_ip}"
    client = _build_client(base, g, defaults)
    url = f"{base}{LOGIN}"
    payload = {"username": username, "password": password, "cookie": 0}
    try:
        trace_event("credential-test legacy request", f"POST {url} user={username}", level=1)
        resp = client.session.post(url, json=payload, verify=not client.insecure, timeout=getattr(client, "request_timeout", client.timeout))
        data = client.response_data(resp)
        text = resp.text
        cookie = data.get("cookie") if isinstance(data, dict) else None
        status_code = int(resp.status_code)
        trace_event("credential-test legacy response", f"POST {url} -> {status_code} body={_cell_text(data if isinstance(data, dict) else text, 240)}", level=1)
        max_session_status = client.login_max_sessions_status(resp, url)
        if max_session_status.get("confirmed"):
            note = f"legacy login failed: max sessions limit hit (HTTP {status_code}; web UI confirmed); {max_session_status.get('note', '')}"
            return {"ok": False, "note": note, "http_status": status_code, "error_kind": "max_sessions", "cleanup_ok": "", "cleanup_note": ""}
        if max_session_status.get("possible"):
            note = f"legacy login failed: HTTP {status_code}; possible max sessions, but web UI did not confirm; {max_session_status.get('note', '')}"
            return {"ok": False, "note": note, "http_status": status_code, "error_kind": "http_426_unconfirmed", "cleanup_ok": "", "cleanup_note": ""}
        if 200 <= status_code < 300 and cookie not in (None, ""):
            cleanup = _credential_cleanup_legacy_session(client, username, password, cookie, keep_verified=keep_verified_session)
            cleanup_ok = bool(cleanup.get("deleted")) or cleanup.get("reason") == "kept_by_request"
            cleanup_note = "kept by request" if cleanup.get("reason") == "kept_by_request" else ("session cleaned" if cleanup.get("deleted") else f"cleanup failed: {_cell_text(cleanup, 140)}")
            note = "legacy login ok" + (f"; {cleanup_note}" if cleanup_note else "")
            return {"ok": True, "note": note, "http_status": status_code, "error_kind": "", "cleanup_ok": cleanup_ok, "cleanup_note": cleanup_note, "cleanup": cleanup}
        kind = _credential_failure_kind(status_code, data if isinstance(data, dict) else text)
        snippet = _cell_text(data if isinstance(data, dict) else text, 180)
        if kind == "max_sessions":
            note = f"legacy login failed: max sessions limit hit (HTTP {status_code}); {snippet}"
        else:
            note = f"legacy login failed: HTTP {status_code}; {snippet}"
        return {"ok": False, "note": note, "http_status": status_code, "error_kind": kind, "cleanup_ok": "", "cleanup_note": ""}
    except requests.RequestException as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        body = getattr(getattr(exc, "response", None), "text", "")
        kind = _credential_failure_kind(status_code, body, exc=exc)
        status_text = f"HTTP {status_code}" if status_code is not None else "no HTTP response"
        note = f"legacy login failed: {kind}; {status_text}; {_short_exception(exc)}"
        return {"ok": False, "note": note, "http_status": "" if status_code is None else status_code, "error_kind": kind, "cleanup_ok": "", "cleanup_note": ""}
    except Exception as exc:
        kind = _credential_failure_kind(None, "", exc=exc)
        return {"ok": False, "note": f"legacy login failed: {kind}; {_short_exception(exc)}", "http_status": "", "error_kind": kind, "cleanup_ok": "", "cleanup_note": ""}

# Try an SSH CLI login with the supplied credential and exit immediately after the EN2.0 prompt shows up.
# This is deliberately read-only; it just knocks on SSH, says hello, and leaves before touching the furniture.
def _credential_test_ssh(target_host: str, username: str, password: str, g, cfg: AppConfig) -> Tuple[bool, str]:
    if pexpect is None:
        return False, "ssh test unavailable: pexpect is not installed"
    host_ip, _ = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    timeout = float(g.timeout if g.timeout is not None else defaults.timeout)
    ssh_args = [
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", f"ConnectTimeout={max(5, int(timeout))}",
        f"{username}@{host_ip}",
    ]
    child = pexpect.spawn("ssh", ssh_args, encoding="utf-8", timeout=max(12.0, timeout), codec_errors="ignore")
    prompt_re = r"EN[0-9.]*>\s*"
    try:
        for _ in range(12):
            idx = child.expect([r"(?i)are you sure you want to continue connecting", r"(?i)(?:password|passphrase).*:", prompt_re, r"(?i)permission denied", pexpect.EOF, pexpect.TIMEOUT])
            if idx == 0:
                child.sendline("yes")
            elif idx == 1:
                child.sendline(password)
            elif idx == 2:
                return True, "ssh cli login ok"
            elif idx == 3:
                return False, "ssh permission denied"
            elif idx == 4:
                return False, "ssh closed before EN2.0 prompt"
            else:
                return False, "ssh login timed out before EN2.0 prompt"
        return False, "ssh login did not reach EN2.0 prompt"
    except Exception as exc:
        return False, _short_exception(exc, "ssh login failed")
    finally:
        try:
            child.sendline("exit")
        except Exception:
            pass
        try:
            child.close(force=True)
        except Exception:
            pass

# Turn credential-test rows into CSV using a command-specific header instead of abusing the outlet CSV shape.
# Passwords stay redacted unless the caller explicitly asks for the sharp end with --show-passwords.
def _write_credential_test_csv(path: str, rows: List[Dict[str, Any]], header_mode: str, show_passwords: bool) -> None:
    header = ["host", "nickname", "requested_host", "username", "password", "method", "legacy_ok", "ssh_ok", "ok", "http_status", "error_kind", "cleanup_ok", "cleanup_note", "notes"]
    target, write_header = _csv_target_for_append(path, header, header_mode)
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    with open(target, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=header)
        if write_header:
            writer.writeheader()
        for row in rows:
            csv_row = _row_with_nickname(row)
            writer.writerow({
                "host": csv_row.get("host", ""),
                "nickname": csv_row.get("nickname", ""),
                "requested_host": row.get("requested_host", ""),
                "username": row.get("username", ""),
                "password": row.get("password" if show_passwords else "password_redacted", ""),
                "method": row.get("method", ""),
                "legacy_ok": row.get("legacy_ok", ""),
                "ssh_ok": row.get("ssh_ok", ""),
                "ok": row.get("ok", ""),
                "http_status": row.get("http_status", ""),
                "error_kind": row.get("error_kind", ""),
                "cleanup_ok": row.get("cleanup_ok", ""),
                "cleanup_note": row.get("cleanup_note", ""),
                "notes": row.get("notes", ""),
            })
    logger.info("credential-test csv: wrote %d rows -> %s", len(rows), target)

# Test one host/credential pair and return one structured row for table/JSON/CSV output.
# This is the resume-friendly unit of work, because retrying one login is better than replaying a whole credential circus.
def _credential_test_one(target_host: str, username: str, password: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, alias = cfg.resolve_host_label(target_host)
    legacy_ok: Optional[bool] = None
    ssh_ok: Optional[bool] = None
    notes: List[str] = []
    http_status = ""
    error_kind = ""
    cleanup_ok = ""
    cleanup_note = ""
    if args.method in ("legacy", "both"):
        legacy_result = _credential_test_legacy(target_host, username, password, g, cfg, keep_verified_session=bool(getattr(args, "keep_verified_sessions", False)))
        legacy_ok = bool(legacy_result.get("ok"))
        notes.append(str(legacy_result.get("note", "")))
        http_status = legacy_result.get("http_status", "")
        error_kind = legacy_result.get("error_kind", "")
        cleanup_ok = legacy_result.get("cleanup_ok", "")
        cleanup_note = legacy_result.get("cleanup_note", "")
    if args.method in ("ssh", "both"):
        ssh_ok, note = _credential_test_ssh(target_host, username, password, g, cfg)
        notes.append(note)
        if not ssh_ok and not error_kind:
            error_kind = "ssh_failed"
    checks = [v for v in (legacy_ok, ssh_ok) if v is not None]
    ok = bool(checks) and all(checks)
    row = {
        "requested_host": target_host,
        "host": host_ip,
        "nickname": alias or "",
        "alias": alias or "",
        "username": username,
        "password": password,
        "password_redacted": _redact_password(password, show=False),
        "method": args.method,
        "legacy_ok": "" if legacy_ok is None else legacy_ok,
        "ssh_ok": "" if ssh_ok is None else ssh_ok,
        "ok": ok,
        "http_status": http_status,
        "error_kind": error_kind,
        "cleanup_ok": cleanup_ok,
        "cleanup_note": cleanup_note,
        "notes": "; ".join(n for n in notes if n),
    }
    logger.info("credential-test host=%s user=%s method=%s ok=%s notes=%s", host_ip, username, args.method, ok, row["notes"])
    return row

# Run credential-test work for one host sequentially so a single PDU does not get session-hammered like a bad pinata.
# The fleet still runs in parallel across hosts, which is where the speedup helps without creating max-session confetti.
def _credential_test_host_worker(target: str, units: List[Tuple[str, str, str, str]], args, g, cfg: AppConfig, checkpoint: CheckpointManager, progress: ProgressReporter, saved_good: Optional[set] = None) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    good_for_host = bool(saved_good and target in saved_good)
    for key, _target, username, password in units:
        if getattr(args, "stop_on_success", False) and good_for_host:
            host_ip, alias = cfg.resolve_host_label(target)
            row = {"requested_host": target, "host": host_ip, "nickname": alias or "", "username": username, "password_redacted": _redact_password(password, show=False), "method": args.method, "ok": False, "notes": "skipped after prior success"}
            checkpoint.mark_done(key, row)
            rows.append(row)
            progress.advance(ok=None, detail=f"host={target} skipped_after_success")
            continue
        row = _credential_test_one(target, username, password, args, g, cfg)
        rows.append(row)
        checkpoint.mark_done(key, row)
        progress.advance(ok=bool(row.get("ok")), detail=f"host={row.get('host')} user={username} ok={row.get('ok')}")
        if getattr(args, "stop_on_success", False) and row.get("ok"):
            good_for_host = True
    return rows

# Build a checkpoint-safe credential-test key without storing raw passwords in /tmp.
# The password hash is just an identifier, not a trophy case for secrets.
def _credential_checkpoint_key(target_host: str, username: str, password: str, method: str) -> str:
    return f"credential-test|{target_host}|{username}|{_checkpoint_hash(password, 16)}|{method}"

# Run the credential-test action across one or many PDUs, then print table/JSON/CSV results and a tiny summary.
# Ctrl+C now exits cleanly with a resume file instead of making you redo the entire credential rodeo.
def run_credential_test(args, g, cfg: AppConfig) -> int:
    requested_targets = _collect_requested_hosts(g, args)
    expanded_targets = _expand_host_selectors(requested_targets, cfg)
    targets = _dedupe_hosts_by_config(requested_targets, cfg)
    if not targets:
        return _control_error("credential-test requires --host, --hosts, or --host-file", getattr(args, "json", False), "credential-test")
    try:
        pairs = _credential_pairs_from_args(args, g, cfg)
    except Exception as exc:
        return _control_error(str(exc), getattr(args, "json", False), "credential-test")
    work_units: List[Tuple[str, str, str, str]] = []
    for target in targets:
        for username, password in pairs:
            key = _credential_checkpoint_key(target, username, password, args.method)
            work_units.append((key, target, username, password))
    checkpoint = CheckpointManager("credential-test", [u[0] for u in work_units], args, g)
    rows: List[Dict[str, Any]] = [_strip_checkpoint_marks(r) for r in checkpoint.saved_records() if isinstance(r, dict)]
    pending = [u for u in work_units if not checkpoint.should_skip(u[0])]
    if getattr(args, "stop_on_success", False):
        already_good = {str(r.get("requested_host") or r.get("host")) for r in rows if r.get("ok")}
        pending = [u for u in pending if u[1] not in already_good]
    # Group by host so each PDU gets one calm sequential login stream while the fleet runs in parallel.
    # This avoids creating our own max-session dumpster fire on a single controller.
    pending_by_host: Dict[str, List[Tuple[str, str, str, str]]] = {}
    for unit in pending:
        pending_by_host.setdefault(unit[1], []).append(unit)
    saved_good_hosts = {str(r.get("requested_host") or r.get("host")) for r in rows if r.get("ok")}
    worker_count = min(len(pending_by_host), max(1, int(g.parallel or 1))) if pending_by_host else 0
    if not getattr(args, "json", False):
        duplicate_groups = _host_duplicate_groups(requested_targets, cfg)
        sample_rows = []
        for target in targets[:3]:
            host_ip, alias = cfg.resolve_host_label(target)
            sample_rows.append([host_ip, alias or "no nick", target])
        plan_rows = [
            ["Raw host selectors", len(requested_targets)],
            ["Expanded host targets", len(expanded_targets)],
            ["Unique resolved hosts", len(targets)],
            ["Duplicate alias groups", len(duplicate_groups)],
            ["Credential pairs", len(pairs)],
            ["Scheduled attempts", len(work_units)],
            ["Pending attempts", len(pending)],
            ["Parallel workers", worker_count],
        ]
        emit_summary_table(g, "Credential test target plan", ["Metric", "Value"], plan_rows)
        if sample_rows:
            emit_summary_table(g, "Credential test sample targets", ["Host", "Nickname", "Requested"], sample_rows)
    verbose_event(f"credential-test parallel hosts={len(pending_by_host)} workers={worker_count} attempts={len(pending)}", level=1)
    progress = ProgressReporter("credential-test", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    try:
        if worker_count <= 1:
            for target, host_units in pending_by_host.items():
                rows.extend(_credential_test_host_worker(target, host_units, args, g, cfg, checkpoint, progress, saved_good_hosts))
        else:
            with ThreadPoolExecutor(max_workers=worker_count) as exe:
                futmap = {exe.submit(_credential_test_host_worker, target, host_units, args, g, cfg, checkpoint, progress, saved_good_hosts): target for target, host_units in pending_by_host.items()}
                for fut in as_completed(futmap):
                    rows.extend(fut.result())
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    rows = [_strip_checkpoint_marks(r) for r in rows]
    checkpoint.finish()
    rows.sort(key=lambda r: (str(r.get("host", "")), str(r.get("username", "")), str(r.get("password_redacted", ""))))
    output_rows = [r for r in rows if r.get("ok")] if getattr(args, "only_working", False) else list(rows)
    if getattr(args, "only_working", False):
        logger.info("credential-test only-working: output rows trimmed from %d to %d", len(rows), len(output_rows))
    if getattr(args, "csv", None):
        _write_credential_test_csv(args.csv, output_rows, getattr(args, "csv_header", "auto"), bool(getattr(args, "show_passwords", False)))
    if getattr(args, "json", False):
        payload_rows = []
        for row in output_rows:
            item = dict(row)
            if not getattr(args, "show_passwords", False):
                item.pop("password", None)
            payload_rows.append(item)
        _print_json_pretty({"ok": any(r.get("ok") for r in rows), "shown_rows": len(output_rows), "total_attempts": len(rows), "exit_code": exit_code_for_results(rows), "summary": summarize_results(rows), "rows": payload_rows})
        return exit_code_for_results(rows)
    table_rows = []
    for row in output_rows:
        table_rows.append([
            row.get("host", ""),
            row.get("nickname", "") or _nickname_for_host_value(row.get("host", "")),
            row.get("username", ""),
            row.get("password" if getattr(args, "show_passwords", False) else "password_redacted", ""),
            row.get("method", ""),
            row.get("legacy_ok", ""),
            row.get("ssh_ok", ""),
            "yes" if row.get("ok") else "no",
            row.get("http_status", ""),
            row.get("error_kind", ""),
            row.get("cleanup_ok", ""),
            row.get("notes", ""),
        ])
    title = "Credential test results" + (" (working only)" if getattr(args, "only_working", False) else "")
    print_ascii_table(title, ["Host", "Nickname", "User", "Password", "Method", "Legacy", "SSH", "OK", "HTTP", "Issue", "Cleanup", "Notes"], table_rows)
    summary_rows = []
    issue_rows = []
    for host in sorted({str(r.get("host", "")) for r in rows}):
        host_rows = [r for r in rows if str(r.get("host", "")) == host]
        host_nick = next((str(r.get("nickname", "")).strip() for r in host_rows if str(r.get("nickname", "")).strip()), _nickname_for_host_value(host))
        good = [r for r in host_rows if r.get("ok")]
        issue_counts: Dict[str, int] = {}
        http_codes = []
        for r in host_rows:
            kind = str(r.get("error_kind", "") or "").strip()
            if kind:
                issue_counts[kind] = issue_counts.get(kind, 0) + 1
            code = str(r.get("http_status", "") or "").strip()
            if code and code not in http_codes:
                http_codes.append(code)
            if kind in ("max_sessions", "unreachable"):
                issue_rows.append([host, r.get("nickname", "") or host_nick, r.get("username", ""), kind, code or "", r.get("notes", "")])
        issue_text = ", ".join(f"{k}:{v}" for k, v in sorted(issue_counts.items())) or "none"
        if not good:
            issue_text = f"no working logins; {issue_text}; http={','.join(http_codes) or 'none'}"
        summary_rows.append([host, host_nick, len(host_rows), len(good), ", ".join(r.get("username", "") for r in good) or "none", issue_text])
    emit_summary_table(g, "Credential test summary", ["Host", "Nickname", "Attempts", "Working", "Working users", "Issues"], summary_rows)
    if issue_rows:
        emit_summary_table(g, "Credential test notable issues", ["Host", "Nickname", "User", "Issue", "HTTP", "Notes"], issue_rows)
    emit_run_summary(g, "Credential test run summary", rows)
    return exit_code_for_results(rows)


# Read a CSV file into dictionaries and keep empty files from pretending they have useful secrets.
# This is local report glue only; no PDU gets poked, no session table gets another tiny bite mark.
def _read_report_csv(path: str) -> List[Dict[str, str]]:
    with open(path, "r", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        return [dict(row) for row in reader]

# Turn common CSV truthy/falsey text into booleans without making report joins read tea leaves.
# Vendor tools love "true", humans love "yes", and CSV files love making everyone slightly annoyed.
def _csv_truthy(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y", "ok", "pass", "passed"}

# Resolve a host-ish CSV row into the canonical IP/name we use for joins.
# Nicknames, requested_host, and raw IPs all land in the same bucket so reports stop missing each other in the hallway.
def _report_host_key(row: Dict[str, Any], cfg: AppConfig) -> str:
    raw = str(row.get("host") or row.get("requested_host") or row.get("Host") or row.get("Requested Host") or "").strip()
    if not raw:
        return ""
    try:
        return cfg.resolve_host_label(raw)[0]
    except Exception:
        return raw

# Join values with stable uniqueness so report cells stay useful instead of becoming comma soup with duplicates.
# Empty values get ignored because blank strings contribute nothing except spreadsheet dandruff.
def _join_unique(values: Iterable[Any], sep: str = ", ") -> str:
    out: List[str] = []
    seen = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return sep.join(out)

# Collapse credential-test rows into one credential summary per host.
# One host can have many attempted logins, so this turns the rodeo into counts and the working combos that matter.
def _aggregate_credential_rows(rows: List[Dict[str, str]], cfg: AppConfig) -> Dict[str, Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, str]]] = {}
    for row in rows:
        key = _report_host_key(row, cfg)
        if key:
            grouped.setdefault(key, []).append(row)
    out: Dict[str, Dict[str, Any]] = {}
    for host, host_rows in grouped.items():
        good = [row for row in host_rows if _csv_truthy(row.get("ok"))]
        cleanup_bad = [row for row in host_rows if str(row.get("cleanup_ok", "")).strip().lower() in {"false", "no", "0"}]
        working_pairs = []
        for row in good:
            user = str(row.get("username") or "").strip()
            password = str(row.get("password") or "").strip()
            working_pairs.append(f"{user}:{password}" if password else user)
        out[host] = {
            "credential_attempts": len(host_rows),
            "credential_working_count": len(good),
            "credential_ok": "yes" if good else "no",
            "credential_working_users": _join_unique(row.get("username") for row in good) or "none",
            "credential_working_credentials": _join_unique(working_pairs) or "none",
            "credential_working_methods": _join_unique(row.get("method") for row in good) or "none",
            "credential_http_statuses": _join_unique(row.get("http_status") for row in host_rows),
            "credential_issues": _join_unique(row.get("error_kind") for row in host_rows if row.get("error_kind")) or "none",
            "credential_cleanup_issues": _join_unique(row.get("cleanup_note") for row in cleanup_bad) or "none",
            "credential_notes": _join_unique((row.get("notes") for row in host_rows if row.get("notes")), sep="; "),
        }
    return out

# Pick the first useful inventory row per host and record duplicate count for the combined report.
# Inventory should be one row per host, but CSV append mode exists, so we defend against duplicate archaeology.
def _index_inventory_rows(rows: List[Dict[str, str]], cfg: AppConfig) -> Dict[str, Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, str]]] = {}
    for row in rows:
        key = _report_host_key(row, cfg)
        if key:
            grouped.setdefault(key, []).append(row)
    out: Dict[str, Dict[str, Any]] = {}
    for host, host_rows in grouped.items():
        row = host_rows[-1]
        merged = dict(row)
        merged["inventory_duplicate_rows"] = len(host_rows)
        out[host] = merged
    return out

JOIN_REPORT_CSV_HEADER = [
    "host", "nickname", "inventory_ok", "firmware_version", "serial_number", "model", "sku", "manufacturer",
    "readback_outlet_count", "expected_outlet_count", "outlet_count_mismatch", "users_csv",
    "credential_ok", "credential_attempts", "credential_working_count", "credential_working_users",
    "credential_working_credentials", "credential_working_methods", "credential_http_statuses",
    "credential_issues", "credential_cleanup_issues", "inventory_duplicate_rows", "notes",
]

# Build one row for the inventory-plus-credential report.
# The shape is intentionally flat so the result can drop into Excel without becoming a nesting-doll crime scene.
def _joined_report_row(host: str, inv: Optional[Dict[str, Any]], cred: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    inv = inv or {}
    cred = cred or {}
    outlet_count = inv.get("readback_outlet_count") or inv.get("cli_outlet_count") or inv.get("redfish_outlet_count") or inv.get("expected_outlet_count") or ""
    notes = []
    if inv.get("error"):
        notes.append(f"inventory: {inv.get('error')}")
    if inv.get("outlet_count_mismatch"):
        notes.append(f"outlet mismatch: {inv.get('outlet_count_mismatch')}")
    if cred.get("credential_issues") and cred.get("credential_issues") != "none":
        notes.append(f"credential issues: {cred.get('credential_issues')}")
    return {
        "host": host,
        "nickname": _nickname_for_host_value(host),
        "inventory_ok": "yes" if _csv_truthy(inv.get("ok")) else ("no" if inv else "missing"),
        "firmware_version": inv.get("firmware_version", ""),
        "serial_number": inv.get("serial_number", ""),
        "model": inv.get("model", ""),
        "sku": inv.get("sku", ""),
        "manufacturer": inv.get("manufacturer", ""),
        "readback_outlet_count": outlet_count,
        "expected_outlet_count": inv.get("expected_outlet_count", ""),
        "outlet_count_mismatch": inv.get("outlet_count_mismatch", ""),
        "users_csv": inv.get("users_csv", ""),
        "credential_ok": cred.get("credential_ok", "missing"),
        "credential_attempts": cred.get("credential_attempts", 0),
        "credential_working_count": cred.get("credential_working_count", 0),
        "credential_working_users": cred.get("credential_working_users", "none"),
        "credential_working_credentials": cred.get("credential_working_credentials", "none"),
        "credential_working_methods": cred.get("credential_working_methods", "none"),
        "credential_http_statuses": cred.get("credential_http_statuses", ""),
        "credential_issues": cred.get("credential_issues", "none"),
        "credential_cleanup_issues": cred.get("credential_cleanup_issues", "none"),
        "inventory_duplicate_rows": inv.get("inventory_duplicate_rows", 0),
        "notes": "; ".join(notes),
    }

# Return the joined report rows based on the include mode.
# Set math does the boring work so nobody has to hand-match 200 PDUs like it is spreadsheet karaoke night.
def _build_join_report_rows(inventory_rows: List[Dict[str, str]], credential_rows: List[Dict[str, str]], cfg: AppConfig, include: str) -> List[Dict[str, Any]]:
    inv_by_host = _index_inventory_rows(inventory_rows, cfg)
    cred_by_host = _aggregate_credential_rows(credential_rows, cfg)
    inv_keys = set(inv_by_host)
    cred_keys = set(cred_by_host)
    if include == "matched":
        keys = inv_keys & cred_keys
    elif include == "inventory":
        keys = inv_keys
    elif include == "credentials":
        keys = cred_keys
    else:
        keys = inv_keys | cred_keys
    return [_joined_report_row(host, inv_by_host.get(host), cred_by_host.get(host)) for host in sorted(keys)]

# Run the local report joiner for inventory and credential-test CSVs.
# It does not touch PDUs; it just stitches reports together so the audit view stops living in separate browser tabs.
def run_join_report(args, g, cfg: AppConfig) -> int:
    try:
        inventory_rows = _read_report_csv(args.inventory_csv)
        credential_rows = _read_report_csv(args.credential_csv)
        rows = _build_join_report_rows(inventory_rows, credential_rows, cfg, getattr(args, "include", "all"))
    except Exception as exc:
        return _control_error(f"join-report failed: {exc}", getattr(args, "json", False), "join-report")
    if getattr(args, "csv", None):
        _csv_write_dicts(args.csv, rows, JOIN_REPORT_CSV_HEADER, getattr(args, "csv_header", "auto"))
    if getattr(args, "json", False):
        _print_json_pretty({"ok": True, "count": len(rows), "rows": rows})
        return 0
    if getattr(args, "table", "summary") == "full":
        table_headers = JOIN_REPORT_CSV_HEADER
        table_rows = [[row.get(col, "") for col in table_headers] for row in rows]
        print_ascii_table("Joined report", table_headers, table_rows)
    else:
        table_rows = [[
            row.get("host", ""), row.get("inventory_ok", ""), row.get("firmware_version", ""),
            row.get("serial_number", ""), row.get("model", ""), row.get("sku", ""),
            row.get("readback_outlet_count", ""), row.get("credential_ok", ""),
            row.get("credential_working_users", ""), row.get("credential_issues", ""), row.get("notes", ""),
        ] for row in rows]
        print_ascii_table("Joined inventory + credential report", ["Host", "Inventory OK", "Firmware", "Serial", "Model", "SKU", "Outlets", "Cred OK", "Working Users", "Cred Issues", "Notes"], table_rows)
    summary = [
        ["Rows", len(rows)],
        ["Inventory CSV rows", len(inventory_rows)],
        ["Credential CSV rows", len(credential_rows)],
        ["Hosts with inventory", sum(1 for row in rows if row.get("inventory_ok") not in ("missing", ""))],
        ["Hosts with working creds", sum(1 for row in rows if row.get("credential_ok") == "yes")],
        ["Hosts without working creds", sum(1 for row in rows if row.get("credential_ok") == "no")],
    ]
    emit_summary_table(g, "Joined report summary", ["Metric", "Value"], summary)
    if getattr(args, "csv", None):
        print(f"Joined report CSV written: {args.csv}")
    return 0

# Keep run_user fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def run_user(args, g, cfg: AppConfig) -> int:
    targets = _resolve_action_hosts(g, args, cfg)
    if not targets:
        msg = 'Error: provide --host, --hosts, or --host-file.'
        if args.json:
            emit_json({'ok': False, 'error': 'missing_host', 'message': msg})
        else:
            print(msg)
        return EXIT_CONFIG
    command = _user_cli_command(args)
    results = []
    for target in targets:
        try:
            res = _run_ssh_cli_command(target, g, cfg, command)
            parsed = None
            if args.user_action == 'list':
                parsed = _parse_user_list(res['output'])
            elif args.user_action == 'roles':
                parsed = _parse_role_list(res['output'])
            elif args.user_action in ('current', 'session-get', 'pwdpolicy-get'):
                parsed = _parse_cli_keyvals(res['output'])
            res['parsed'] = parsed
            results.append(res)
        except Exception as exc:
            host_ip, alias = cfg.resolve_host_label(target)
            results.append({'ok': False, 'requested_host': target, 'host': host_ip, 'alias': alias, 'command': _redact_cli_command_text(command), 'error': str(exc)})
    if args.json:
        rc = exit_code_for_results(results)
        emit_json({'ok': rc == EXIT_OK, 'action': 'user', 'subcommand': args.user_action, 'exit_code': rc, 'summary': summarize_results(results), 'results': results})
        return rc
    if args.user_action == 'list':
        rows = [[r['host'], item.get('username',''), item.get('privilege',''), item.get('role_id','')] for r in results for item in (r.get('parsed') or [])]
        if rows:
            print_ascii_table('Users', ['Host', 'Username', 'Privilege/Role', 'Role ID'], rows)
    elif args.user_action == 'roles':
        rows = [[r['host'], item.get('role_name',''), item.get('admin_required',''), item.get('description','')] for r in results for item in (r.get('parsed') or [])]
        if rows:
            print_ascii_table('Roles', ['Host', 'Role Name', 'Admin Required', 'Description'], rows)
    elif args.user_action in ('current', 'session-get', 'pwdpolicy-get'):
        rows = [[r['host'], k, v] for r in results for k, v in (r.get('parsed') or {}).items()]
        if rows:
            print_ascii_table(f'User {args.user_action}', ['Host', 'Field', 'Value'], rows)
    else:
        rows = []
        for r in results:
            note_src = r.get('output') or r.get('error') or ''
            note = note_src.splitlines()[0] if note_src else ''
            rows.append([r.get('host'), args.user_action, 'yes' if r.get('ok') else 'no', note])
        print_ascii_table('User actions', ['Host', 'Action', 'OK', 'Note'], rows)
    failures = [r for r in results if not r.get('ok')]
    if failures:
        print_ascii_table('User failures', ['Host', 'Error'], [[r.get('host'), r.get('error','')] for r in failures])
    emit_run_summary(g, "User run summary", results)
    return exit_code_for_results(results)

# Keep run_logs fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def run_logs(args, g, cfg: AppConfig) -> int:
    targets = _resolve_action_hosts(g, args, cfg)
    if not targets:
        msg = 'Error: provide --host, --hosts, or --host-file.'
        if args.json:
            emit_json({'ok': False, 'error': 'missing_host', 'message': msg})
        else:
            print(msg)
        return EXIT_CONFIG
    results = []
    for target in targets:
        try:
            data = _load_log_text_for_host(target, args, g, cfg)
            text = data.get('text', '')
            if args.logs_action == 'fetch':
                if args.output and len(targets) == 1:
                    pathlib.Path(args.output).write_text(text, encoding='utf-8')
                    data['saved_to'] = args.output
                elif args.output_dir:
                    outdir = pathlib.Path(args.output_dir)
                    outdir.mkdir(parents=True, exist_ok=True)
                    out = outdir / f"{data['host'].replace('/', '_')}_{args.kind}.log"
                    out.write_text(text, encoding='utf-8')
                    data['saved_to'] = str(out)
            elif args.logs_action == 'review':
                lines = [ln for ln in text.splitlines() if ln.strip()]
                data['review_lines'] = lines[-max(1, args.tail):]
            else:
                data['summary'] = _summarize_log_text(text, top=args.top)
            results.append(data)
        except Exception as exc:
            host_ip, alias = cfg.resolve_host_label(target)
            results.append({'ok': False, 'requested_host': target, 'host': host_ip, 'alias': alias, 'error': str(exc)})
    if args.json:
        rc = exit_code_for_results(results)
        emit_json({'ok': rc == EXIT_OK, 'action': 'logs', 'subcommand': args.logs_action, 'exit_code': rc, 'summary': summarize_results(results), 'results': results})
        return rc
    if args.logs_action == 'fetch':
        rows = [[r.get('host'), args.kind, r.get('source',''), r.get('saved_to','(memory only)')] for r in results if r.get('ok')]
        print_ascii_table('Log fetch', ['Host', 'Kind', 'Source', 'Saved To'], rows)
    elif args.logs_action == 'review':
        for r in results:
            if not r.get('ok'):
                continue
            print(f"\nLog review: {r.get('host')} ({args.kind})\n")
            for line in r.get('review_lines') or []:
                print(line)
            print()
    elif args.logs_action == 'summarize':
        rows = []
        top_rows = []
        for r in results:
            s = r.get('summary') or {}
            sev = s.get('severity') or {}
            rows.append([r.get('host'), s.get('line_count', 0), sev.get('error', 0), sev.get('warning', 0), sev.get('info', 0)])
            for msg, count in s.get('top_messages') or []:
                top_rows.append([r.get('host'), count, msg])
        emit_summary_table(g, 'Log summary', ['Host', 'Lines', 'Errors', 'Warnings', 'Info'], rows)
        if top_rows:
            emit_summary_table(g, 'Recurring log messages', ['Host', 'Count', 'Message'], top_rows)
    elif args.logs_action == 'catalog-errors':
        rows = [[r.get('host'), count, msg] for r in results for msg, count in ((r.get('summary') or {}).get('top_errors') or [])]
        emit_summary_table(g, 'Cataloged log errors', ['Host', 'Count', 'Message'], rows)
    failures = [r for r in results if not r.get('ok')]
    if failures:
        print_ascii_table('Log failures', ['Host', 'Error'], [[r.get('host'), r.get('error','')] for r in failures])
    return EXIT_OK if not failures else EXIT_FAILED


# Turn a host, globals, and config into the common client/auth objects health-check needs.
def _health_context(target_host: str, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, alias = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    pduid_lookup = cfg.pduid_map().get(target_host) or cfg.pduid_map().get(str(target_host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if getattr(g, "pduid", None) is not None else (pduid_lookup or defaults.pduid)
    scheme = "http" if (g.http if g.http is not None else defaults.http) else "https"
    base = f"{scheme}://{host_ip}"
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError("provide --user/--password or add [auth] to config")
    client = _build_client(base, g, defaults)
    return {"host": host_ip, "requested_host": target_host, "alias": alias, "base": base, "pduid": pduid, "user": user, "password": pw, "client": client, "auth": HTTPBasicAuth(user, pw)}

# Normalize a vendor key so recursive inventory lookups can catch SerialNumber, serial_number, and serial-number without three separate tantrums.
# Embedded device APIs are allergic to consistency, so we sand the keys down before comparing them.
def _norm_vendor_key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())

# Parse the first integer-ish value for a list of likely field names from a legacy or Redfish payload.
# This walks nested blobs because vendor JSON likes to hide useful values like it owes them money.
def _first_intish(obj: Any, names: List[str]) -> Optional[int]:
    wanted = {_norm_vendor_key(name) for name in names}
    found: List[int] = []

    # Walk nested dictionaries/lists so weird vendor payloads still cough up useful counts.
    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if _norm_vendor_key(key) in wanted:
                    try:
                        found.append(int(str(child).strip()))
                    except Exception:
                        pass
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(obj)
    return found[0] if found else None

# Return the first non-empty value for a family of likely vendor field names, searching nested dict/list payloads.
# This is the polite version of shaking the PDU upside down until firmware/serial/model falls out.
def _first_payload_value(payloads: Iterable[Any], names: List[str]) -> str:
    wanted = {_norm_vendor_key(name) for name in names}
    found: List[str] = []

    # Walk every blob recursively and collect only scalar values that look useful enough to print.
    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if _norm_vendor_key(key) in wanted and child not in (None, ""):
                    if not isinstance(child, (dict, list)):
                        text = str(child).strip()
                        if text:
                            found.append(text)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    for payload in payloads:
        walk(payload)
    return found[0] if found else ""

# Clean snmpget output into a printable scalar instead of leaking net-snmp formatting confetti into CSV.
# The -Oqv flag should already return the bare value, but old systems love exceptions more than consistency.
def _clean_snmp_value(raw: str) -> str:
    text = str(raw or "").strip()
    if not text or re.search(r"(?i)(no such|timeout|unknown object|authentication failure|not in view)", text):
        return ""
    text = re.sub(r"(?i)^(STRING|INTEGER|Gauge32|Counter32|Counter64|OID|Timeticks|Hex-STRING):\s*", "", text).strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    return " ".join(text.split()).strip()

# Run one batched snmpget for a map of OIDs so inventory does not fork thirty tiny timeout machines per host.
def _snmp_get_inventory_values(host: str, oid_map: Dict[str, str], settings: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    if not settings or settings.get("disabled") or not settings.get("community"):
        return {}, ""
    snmpget = shutil.which("snmpget")
    if not snmpget:
        return {}, "snmpget command not found"
    if not oid_map:
        return {}, ""
    version = settings.get("version") or "2c"
    timeout = float(settings.get("timeout", 1.0))
    retries = int(settings.get("retries", 0))
    items = list(oid_map.items())
    cmd = [snmpget, f"-v{version}", "-c", str(settings["community"]), "-Oqv", "-t", str(timeout), "-r", str(retries), str(host)]
    cmd.extend(oid for _key, oid in items)
    try:
        proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=max(2.0, timeout * (retries + 1) + 2.0))
    except subprocess.TimeoutExpired:
        return {}, "snmpget timed out"
    except Exception as exc:
        return {}, _short_exception(exc, "snmpget failed")
    stderr_msg = _clean_snmp_value(proc.stderr)
    lines = [line.rstrip("\n") for line in str(proc.stdout or "").splitlines()]
    values: Dict[str, str] = {}
    for (key, _oid), line in zip(items, lines):
        value = _clean_snmp_value(line)
        if value:
            values[key] = value
    if proc.returncode != 0 and not values:
        return {}, stderr_msg or f"snmpget rc={proc.returncode}"
    if len(lines) < len(items) and not values:
        return {}, stderr_msg or f"snmpget returned {len(lines)} values for {len(items)} OIDs"
    return values, stderr_msg if proc.returncode != 0 else ""

# Split a numeric SNMP walk line into OID and cleaned value without trusting vendor output to be polite.
def _parse_snmp_walk_line(line: str) -> Tuple[str, str]:
    text = str(line or "").strip()
    if " = " in text:
        oid_text, value_text = text.split(" = ", 1)
    elif " " in text:
        oid_text, value_text = text.split(None, 1)
    else:
        return "", ""
    oid_text = oid_text.strip().lstrip(".")
    return oid_text, _clean_snmp_value(value_text)

# Convert a simple numeric SNMP enumeration into a human label while preserving the raw value when unknown.
def _snmp_enum(value: Any, mapping: Dict[str, str]) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return mapping.get(text, text)

# Convert integer-ish SNMP values into scaled decimal strings, returning blank when firmware hands us confetti.
def _snmp_scaled(value: Any, divisor: float, places: int = 2) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return f"{float(text) / float(divisor):.{places}f}"
    except Exception:
        return ""

# Walk the Enlogic outlet subtree once and map column OIDs back into per-outlet rows.
def _snmp_walk_outlet_values(host: str, settings: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, str]], str]:
    if not settings or settings.get("disabled") or not settings.get("community"):
        return {}, "SNMP community is not configured"
    snmpwalk = shutil.which("snmpwalk")
    if not snmpwalk:
        return {}, "snmpwalk command not found"
    version = settings.get("version") or "2c"
    timeout = float(settings.get("timeout", 1.0))
    retries = int(settings.get("retries", 0))
    cmd = [snmpwalk, "-On", f"-v{version}", "-c", str(settings["community"]), "-t", str(timeout), "-r", str(retries), str(host), SNMP_OUTLET_SUBTREE_OID]
    try:
        proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=max(5.0, timeout * (retries + 1) * 8.0 + 5.0))
    except subprocess.TimeoutExpired:
        return {}, "snmpwalk timed out"
    except Exception as exc:
        return {}, _short_exception(exc, "snmpwalk failed")
    stderr_msg = _clean_snmp_value(proc.stderr)
    by_index: Dict[str, Dict[str, str]] = {}
    column_prefixes = {key: oid.strip().lstrip(".") + "." for key, oid in SNMP_OUTLET_COLUMN_MAP.items()}
    for line in str(proc.stdout or "").splitlines():
        oid_text, value = _parse_snmp_walk_line(line)
        if not oid_text or not value:
            continue
        for field, prefix in column_prefixes.items():
            if oid_text.startswith(prefix):
                outlet_index = oid_text[len(prefix):].split(".", 1)[0]
                if outlet_index:
                    by_index.setdefault(outlet_index, {})[field] = value
                break
    if proc.returncode != 0 and not by_index:
        return {}, stderr_msg or f"snmpwalk rc={proc.returncode}"
    if not by_index:
        return {}, stderr_msg or "SNMP outlet subtree returned no outlet rows"
    return by_index, stderr_msg if proc.returncode != 0 else ""

# Convert raw SNMP outlet rows into CSV-friendly records with both raw and normalized values.
def _snmp_outlet_rows_for_host(target_host: str, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, alias = cfg.resolve_host_label(target_host)
    settings = cfg.snmp_settings(g)
    if settings.get("disabled"):
        return {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "error": "SNMP is disabled by --no-snmp", "rows": []}
    if not settings.get("community"):
        return {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "error": "SNMP community is not configured", "rows": []}
    raw_rows, error = _snmp_walk_outlet_values(host_ip, settings)
    if not raw_rows:
        return {"ok": False, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "error": error or "no SNMP outlet rows returned", "rows": []}
    rows: List[Dict[str, Any]] = []
    state_map = {"0": "off", "1": "on", "2": "on", "7": "unknown"}
    startup_map = {"0": "off", "1": "on", "2": "lastknown"}
    load_map = {"1": "upperCritical", "2": "upperWarning", "3": "lowerWarning", "4": "lowerCritical", "5": "normal", "6": "off"}
    for outlet_index in sorted(raw_rows, key=lambda x: int(x) if str(x).isdigit() else str(x)):
        raw = raw_rows[outlet_index]
        outlet_number = raw.get("switched_status_number") or raw.get("switched_number") or raw.get("control_number") or raw.get("metered_status_number") or raw.get("metered_number") or outlet_index
        outlet_name = raw.get("switched_status_name") or raw.get("switched_properties_name") or raw.get("switched_config_name") or raw.get("control_name") or raw.get("metered_status_name") or raw.get("metered_properties_name") or raw.get("metered_config_name") or ""
        switch_state = _snmp_enum(raw.get("switch_state_raw") or raw.get("control_command_raw"), state_map)
        current_amps = _snmp_scaled(raw.get("current_hundredths_amp"), 100.0, 2)
        power_factor = _snmp_scaled(raw.get("power_factor_raw"), 100.0, 2)
        resettable_energy = _snmp_scaled(raw.get("resettable_energy_tenths_kwh"), 10.0, 1)
        rows.append({
            "host": host_ip,
            "nickname": alias or "",
            "requested_host": target_host,
            "ok": "true",
            "error": error or "",
            "outlet_index": outlet_index,
            "outlet_number": outlet_number,
            "outlet_name": outlet_name,
            "switch_state": switch_state,
            "startup_state": _snmp_enum(raw.get("startup_state_raw"), startup_map),
            "load_state": _snmp_enum(raw.get("load_state_raw"), load_map),
            "current_amps": current_amps,
            "active_power_watts": raw.get("active_power_watts", ""),
            "power_factor": power_factor,
            "peak_power_watts": raw.get("peak_power_watts", ""),
            "peak_power_timestamp": raw.get("peak_power_timestamp", ""),
            "peak_power_start_time": raw.get("peak_power_start_time", ""),
            "resettable_energy_kwh": resettable_energy,
            "circuit_breaker": raw.get("switched_circuit_breaker") or raw.get("metered_circuit_breaker") or "",
            "input_phase_layout": raw.get("switched_input_phase_layout") or raw.get("metered_input_phase_layout") or "",
            "power_rating": raw.get("metered_power_rating", ""),
            "on_delay_seconds": raw.get("on_delay_seconds", ""),
            "off_delay_seconds": raw.get("off_delay_seconds", ""),
            "reboot_duration_seconds": raw.get("reboot_duration_seconds", ""),
            "raw_fields": ", ".join(sorted(raw.keys())),
        })
    return {"ok": True, "host": host_ip, "nickname": alias or "", "requested_host": target_host, "error": error or "", "rows": rows}

# Pull optional SNMP inventory fields from Enlogic nameplate, properties, and unit status tables.
# SNMP only fills blanks from web/Redfish/CLI, because newer data sources get first refusal before the fallback goblin enters.
def _inventory_fetch_snmp_inventory(host: str, g, cfg: AppConfig) -> Tuple[Dict[str, str], str]:
    settings = cfg.snmp_settings(g)
    return _snmp_get_inventory_values(host, SNMP_INVENTORY_OIDS, settings)

# Return the first non-empty value, preferring already-collected API data and using SNMP only when it actually helps.
def _prefer_inventory_value(primary: Any, snmp_inventory: Dict[str, str], snmp_key: str, filled_keys: List[str]) -> str:
    primary_text = str(primary or "").strip()
    if primary_text:
        return primary_text
    fallback_text = str(snmp_inventory.get(snmp_key, "") or "").strip()
    if fallback_text:
        filled_keys.append(snmp_key)
    return fallback_text

# Collect one host's health signals without changing device settings behind your back.
def _health_check_one(target_host: str, g, cfg: AppConfig, args) -> Dict[str, Any]:
    row: Dict[str, Any] = {"requested_host": target_host, "checks": [], "warnings": [], "errors": []}
    try:
        ctx = _health_context(target_host, g, cfg)
        client: PDUClient = ctx["client"]
        row.update({k: ctx[k] for k in ("host", "alias", "base", "pduid")})
        auth = ctx["auth"]
        user = ctx["user"]
        pw = ctx["password"]

        # Verify legacy login/cookie because the vendor XHR controls depend on that path.
        try:
            cookie = client.login_cookie(user, pw, fresh=getattr(g, "fresh_session", False), validate_cached=False)
            row["login_cookie"] = cookie
            row["checks"].append("legacy_login_ok")
        except Exception as exc:
            row["errors"].append(_short_exception(exc, "legacy login failed"))

        # Read legacy inventory because it often exposes vendor fields not present in Redfish.
        legacy: Dict[str, Any] = {}
        try:
            legacy = _payload_dict(_inventory_fetch_legacy_info(client))
            row["legacy_ok"] = True
            row["checks"].append("legacy_inventory_ok")
        except Exception as exc:
            row["legacy_ok"] = False
            row["warnings"].append(_short_exception(exc, "legacy inventory read failed"))

        # Read Redfish inventory only; do not auto-enable it from a health check.
        rf_manager = rf_system = rf_pdu = {}
        rf_status: Dict[int, str] = {}
        try:
            _payload_dict(client.rf_get(RF_ROOT, auth))
            rf_manager = _payload_dict(client.rf_get(RF_MANAGER, auth))
            rf_system = _payload_dict(client.rf_get(RF_SYSTEM, auth))
            rf_pdu = _payload_dict(client.rf_get(RF_PDU.format(pduid=ctx["pduid"]), auth))
            row["redfish_ok"] = True
            row["checks"].append("redfish_inventory_ok")
            rf_status, rf_names, rf_powers, rf_pfs = client.fetch_metric_maps(ctx["pduid"], auth)
        except Exception as exc:
            row["redfish_ok"] = False
            row["warnings"].append(_short_exception(exc, "redfish read failed"))

        # Compare outlet readback against SSH CLI where possible, because firmware/API drift is a bastard gremlin.
        cli_status: Dict[int, str] = {}
        cli_error = None
        if not getattr(args, "skip_cli", False):
            try:
                cli_status, cli_names, cli_powers, cli_pfs, cli_details, cli_error = _vendor_cli_fetch_metric_maps(client, ctx["host"], user, pw, ctx["pduid"])
                if cli_error:
                    row["warnings"].append(cli_error)
                elif cli_status:
                    row["checks"].append("ssh_cli_outlets_ok")
            except Exception as exc:
                row["warnings"].append(f"ssh cli check failed: {exc}")
        else:
            row["warnings"].append("ssh cli check skipped")

        rf_count = len(rf_status)
        cli_count = len(cli_status)
        expected_count = _first_intish(legacy, ["outlet_num", "outletnum", "outlet_count", "outletcount", "num_outlets", "outlets"])
        health_payloads = [legacy, rf_pdu, rf_system, rf_manager]
        health_serial = _first_payload_value(health_payloads, ["SerialNumber", "serial", "serial_number", "serialnum", "serial_no", "pdu_serial", "pduserial", "DeviceSerialNumber"])
        health_model = _first_payload_value(health_payloads, ["Model", "model", "ProductName", "product_name", "DeviceModel", "pdu_type", "pdutype"])
        health_firmware = _first_payload_value(health_payloads, ["fwver", "fw_ver", "firmware", "FirmwareVersion", "firmware_version", "SoftwareVersion", "software_version", "swver", "appver", "version"])
        snmp_inventory: Dict[str, str] = {}
        snmp_error = ""
        snmp_filled: List[str] = []
        snmp_inventory, snmp_error = _inventory_fetch_snmp_inventory(ctx["host"], g, cfg)
        if snmp_error:
            row["warnings"].append(f"snmp inventory fallback: {snmp_error}")
        row.update({
            "sku": _first_payload_value(health_payloads, ["SKU", "sku", "PartSKU", "ProductSKU"]),
            "serial_number": _prefer_inventory_value(health_serial, snmp_inventory, "serial_number", snmp_filled),
            "firmware_version": _prefer_inventory_value(health_firmware, snmp_inventory, "firmware_version", snmp_filled),
            "model": _prefer_inventory_value(health_model, snmp_inventory, "model", snmp_filled),
            "mac_eth0": _prefer_inventory_value(_first_payload_value(health_payloads, ["MACAddress", "mac", "mac_eth0", "macaddress", "EthernetMACAddress"]), snmp_inventory, "mac_eth0", snmp_filled),
            "redfish_outlet_count": rf_count,
            "cli_outlet_count": cli_count,
            "expected_outlet_count": expected_count if expected_count is not None else _prefer_inventory_value("", snmp_inventory, "snmp_outlet_count", snmp_filled),
            "snmp_filled_fields": ", ".join(sorted(set(snmp_filled))),
        })
        if rf_count and cli_count and rf_count != cli_count:
            row["errors"].append(f"outlet count mismatch: redfish={rf_count}, cli={cli_count}")
        if expected_count and cli_count and expected_count != cli_count:
            row["warnings"].append(f"legacy expected outlet count differs from cli: legacy={expected_count}, cli={cli_count}")
        if rf_count and cli_count:
            mismatched_ports = []
            for port in sorted(set(rf_status) & set(cli_status)):
                if rf_status.get(port) != cli_status.get(port):
                    mismatched_ports.append(f"{port}:{rf_status.get(port)}!={cli_status.get(port)}")
            if mismatched_ports:
                row["errors"].append("state mismatch " + ", ".join(mismatched_ports[:12]))
        if not row.get("serial_number"):
            row["warnings"].append("serial number was blank from available inventory sources")
        if not row.get("firmware_version"):
            row["warnings"].append("firmware version was blank from available inventory sources")
        if not rf_count and not cli_count:
            row["errors"].append("no outlet readback from Redfish or SSH CLI")
        row["ok"] = not row["errors"]
        return row
    except Exception as exc:
        row["ok"] = False
        row["errors"].append(str(exc))
        return row

# Print health-check results in a compact table plus the warning/error junk drawer underneath.
def _print_health_results(results: List[Dict[str, Any]], g=None) -> None:
    rows = []
    notes = []
    for item in results:
        rows.append([
            item.get("host") or item.get("requested_host"),
            "yes" if item.get("ok") else "no",
            item.get("firmware_version", ""),
            item.get("serial_number", ""),
            item.get("model", ""),
            item.get("redfish_outlet_count", ""),
            item.get("cli_outlet_count", ""),
            item.get("expected_outlet_count", ""),
        ])
        for msg in item.get("errors", []):
            notes.append([item.get("host") or item.get("requested_host"), "ERROR", msg])
        for msg in item.get("warnings", []):
            notes.append([item.get("host") or item.get("requested_host"), "WARN", msg])
    emit_summary_table(g, "Health check summary", ["Host", "OK", "Firmware", "Serial", "Model", "RF Outlets", "CLI Outlets", "Expected"], rows)
    if notes:
        emit_summary_table(g, "Health check notes", ["Host", "Level", "Message"], notes)

# Run the non-mutating health check: poke the PDU, compare stories, and avoid changing settings because we are not here to commit crimes today.
def run_health_check(args, g, cfg: AppConfig) -> int:
    targets = _resolve_action_hosts(g, args, cfg)
    if not targets:
        msg = "Error: provide --host, --hosts, or --host-file."
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": "missing_host", "message": msg})
        else:
            print(msg)
            _print_examples_for("health-check", g.host)
        return 1
    unit_keys = [f"health-check|{target}" for target in targets]
    checkpoint = CheckpointManager("health-check", unit_keys, args, g)
    results = [_strip_checkpoint_marks(r) for r in checkpoint.saved_records() if isinstance(r, dict)]
    pending = [(key, target) for key, target in zip(unit_keys, targets) if not checkpoint.should_skip(key)]
    progress = ProgressReporter("health-check", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    max_workers = g.parallel if g.parallel is not None else min(DEFAULT_PARALLEL, max(1, len(targets)))
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futmap = {ex.submit(_health_check_one, target, g, cfg, args): (key, target) for key, target in pending}
            for fut in as_completed(futmap):
                key, target = futmap[fut]
                item = fut.result()
                results.append(item)
                checkpoint.mark_done(key, item)
                progress.advance(ok=bool(item.get("ok")), detail=f"host={item.get('host') or item.get('requested_host') or target}")
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    results = [_strip_checkpoint_marks(r) for r in results]
    checkpoint.finish()
    results.sort(key=lambda item: item.get("host") or item.get("requested_host") or "")
    overall_ok = all(item.get("ok") for item in results)
    if getattr(args, "json", False):
        emit_json({"ok": overall_ok, "action": "health-check", "exit_code": exit_code_for_results(results), "summary": summarize_results(results), "results": results})
    else:
        _print_health_results(results, g)
    if not getattr(args, "json", False):
        emit_run_summary(g, "Health-check run summary", results)
    return exit_code_for_results(results)


# Run the interactive EN2.0 CLI manager reboot flow, including the Y/N confirmation prompt.
def _run_cli_reboot_command(target_host: str, g, cfg: AppConfig, command: str = "sys rst 1") -> Dict[str, Any]:
    if pexpect is None:
        raise RuntimeError("pexpect is required for SSH CLI reboot but is not installed")
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        raise RuntimeError("provide --user/--password or add [auth] to config")
    host_ip, alias = cfg.resolve_host_label(target_host)
    defaults = cfg.defaults()
    timeout = float(g.timeout if g.timeout is not None else defaults.timeout)
    ssh_args = [
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", f"ConnectTimeout={max(5, int(timeout))}",
        f"{user}@{host_ip}",
    ]
    prompt_re = r"EN[0-9.]*>\s*"
    reboot_prompt_re = r"System Reboot now, Are you sure\?\(Y/N\):\s*$"
    trace_event("ssh spawn", "ssh " + " ".join(ssh_args[:-1]) + " " + ssh_args[-1], level=1)
    child = pexpect.spawn("ssh", ssh_args, encoding="utf-8", timeout=max(15.0, timeout), codec_errors="ignore")
    transcript_parts: List[str] = []
    logged_in = False
    try:
        for _ in range(12):
            idx = child.expect([r"(?i)are you sure you want to continue connecting", r"(?i)(?:password|passphrase).*:", prompt_re, pexpect.EOF, pexpect.TIMEOUT])
            transcript_parts.append(child.before or "")
            if idx == 0:
                cli_transcript_event('send', 'yes')
                child.sendline("yes")
            elif idx == 1:
                child.sendline(pw)
            elif idx == 2:
                logged_in = True
                break
            elif idx == 3:
                break
            else:
                raise RuntimeError(f"SSH login timed out before prompt for {host_ip}")
        if not logged_in:
            raise RuntimeError(f"Failed to reach EN2.0 prompt on {host_ip}")

        trace_event("cli command", f"{host_ip}: {command}", level=1)
        cli_transcript_event('send', command)
        child.sendline(command)
        idx = child.expect([reboot_prompt_re, prompt_re, pexpect.EOF, pexpect.TIMEOUT])
        transcript_parts.append(child.before or "")
        cli_transcript_event('recv', child.before or "")
        confirmed = False
        if idx == 0:
            cli_transcript_event('send', 'Y')
            child.sendline("Y")
            confirmed = True
            try:
                child.expect([pexpect.EOF, pexpect.TIMEOUT], timeout=2)
            except Exception:
                pass
        elif idx == 1:
            # Some firmware accepts the command without a second confirmation prompt.
            confirmed = False
        elif idx == 3:
            raise RuntimeError(f"CLI reboot command timed out on {host_ip}: {command}")

        transcript = _strip_ansi("".join(transcript_parts)).strip()
        if getattr(g, "debug", False) or getattr(g, "verbose", 0):
            trace_event("cli reboot transcript", f"host={host_ip} cmd={command}\n{transcript}", level=2)
        return {
            "ok": True,
            "requested_host": target_host,
            "host": host_ip,
            "alias": alias,
            "nickname": alias or "",
            "action": "restart",
            "command": command,
            "confirmed": confirmed,
            "transcript": transcript,
        }
    finally:
        try:
            child.close(force=True)
        except Exception:
            pass

# Normalize the vendor startup-state spelling before we send it to the box.
# The manual says on/off/lastknown, so we keep the parser boring and avoid creative firmware fan fiction.
def _normalize_poweronstate_state(value: str) -> str:
    state = str(value or "").strip().lower().replace("_", "").replace("-", "")
    aliases = {"on": "on", "off": "off", "lastknown": "lastknown", "last": "lastknown", "lastknownstate": "lastknown"}
    if state not in aliases:
        raise ValueError("poweronstate must be one of: on, off, lastknown")
    return aliases[state]

# Build the documented EN2.0 command for setting outlet startup state.
# Actual syntax from the manual: dev outlet <pduID> <outlet> set poweronstate <on|off|lastknown>.
def _cli_poweronstate_command(pduid: int, outlet_num: int, state: str) -> str:
    state = _normalize_poweronstate_state(state)
    return f"dev outlet {int(pduid)} {int(outlet_num)} set poweronstate {state}"

# Resolve the outlet list for --all using the documented SSH CLI status command.
# We avoid guessing an undocumented all-outlets setter, because firmware roulette is not a maintenance plan.
def _resolve_poweronstate_ports(target_host: str, args, g, cfg: AppConfig) -> Tuple[str, int, List[int], Dict[int, str], Dict[int, str], Dict[int, Dict[str, Any]], Dict[str, Any]]:
    defaults = cfg.defaults()
    host_ip, _ = cfg.resolve_host_label(target_host)
    pduid_lookup = cfg.pduid_map().get(target_host) or cfg.pduid_map().get(str(target_host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
    if getattr(args, "port", None):
        return host_ip, pduid, sorted(set(int(p) for p in args.port)), {}, {}, {}, {"source": "explicit", "reliable": True}
    raw = _run_ssh_cli_command(target_host, g, cfg, f"dev outlet {pduid} status")
    status, names, _powers, _pfs, details = _parse_vendor_cli_outlet_status(str(raw.get("output", "")))
    if not status:
        preview = re.sub(r"\s+", " ", str(raw.get("output", ""))).strip()[:160]
        raise RuntimeError(f"could not discover outlets for --all from CLI status; use --port or check CLI output. Preview: {preview}")
    return host_ip, pduid, sorted(status.keys()), status, names, details, {"source": "ssh_cli", "reliable": True}


# Read current startup-state values from the documented CLI status table.
# This is the read-only sibling to the setter, because a knob you cannot inspect is just a tiny chaos lever.
def _run_poweronstate_list_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    defaults = cfg.defaults()
    host_ip, _alias = cfg.resolve_host_label(target_host)
    pduid_lookup = cfg.pduid_map().get(target_host) or cfg.pduid_map().get(str(target_host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
    raw = _run_ssh_cli_command(target_host, g, cfg, f"dev outlet {pduid} status")
    status, names, _powers, _pfs, details = _parse_vendor_cli_outlet_status(str(raw.get("output", "")))
    if not status:
        preview = re.sub(r"\s+", " ", str(raw.get("output", ""))).strip()[:180]
        raise RuntimeError(f"could not parse PowerOnState from CLI outlet status. Preview: {preview}")
    ports = sorted(set(int(p) for p in getattr(args, "port", []) or [])) if getattr(args, "port", None) else sorted(status.keys())
    rows = []
    for outlet_num in ports:
        if outlet_num not in status and outlet_num not in details:
            continue
        rows.append((host_ip,) + _outlet_row_tuple(outlet_num, status, names, details))
    return {"ok": bool(rows), "requested_host": target_host, "host": host_ip, "pduid": pduid, "ports": ports, "rows": rows, "raw_output": raw.get("output", "")}

# Apply startup-state changes to one host over SSH CLI and return rows shaped like the outlet table.
# One SSH command per outlet is not glamorous, but it is explicit, debuggable, and less likely to summon firmware demons.
def _run_poweronstate_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    state = _normalize_poweronstate_state(getattr(args, "state", ""))
    host_ip, pduid, ports, status, names, details, discover_info = _resolve_poweronstate_ports(target_host, args, g, cfg)
    commands = [_cli_poweronstate_command(pduid, outlet_num, state) for outlet_num in ports]
    results: List[Dict[str, Any]] = []
    try:
        cli_bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
        for outlet_num, item in zip(ports, cli_bundle.get("outputs", [])):
            output = str(item.get("output", ""))
            ok = "SUCCESS" in output.upper()
            results.append({"outlet": outlet_num, "ok": bool(ok), "command": item.get("command"), "output": output})
    except Exception as exc:
        for outlet_num, command in zip(ports, commands):
            results.append({"outlet": outlet_num, "ok": False, "command": command, "error": str(exc)})
    readback_status: Dict[int, str] = {}
    readback_names: Dict[int, str] = dict(names)
    readback_details: Dict[int, Dict[str, Any]] = dict(details)
    try:
        raw = _run_ssh_cli_command(target_host, g, cfg, f"dev outlet {pduid} status")
        readback_status, readback_names, _, _, readback_details = _parse_vendor_cli_outlet_status(str(raw.get("output", "")))
    except Exception as exc:
        discover_info = dict(discover_info or {})
        discover_info["readback_error"] = str(exc)
    rows = []
    for outlet_num in ports:
        detail = readback_details.get(outlet_num, {})
        if not detail:
            detail = dict(details.get(outlet_num, {})) if isinstance(details, dict) else {}
        detail["state_on_startup"] = detail.get("state_on_startup") or state.upper()
        row_names = readback_names or names
        row_status = readback_status or status or {outlet_num: ""}
        rows.append((host_ip,) + _outlet_row_tuple(outlet_num, row_status, row_names, {outlet_num: detail}))
    return {"ok": all(r.get("ok") for r in results), "requested_host": target_host, "host": host_ip, "pduid": pduid, "state": state, "ports": ports, "rows": rows, "results": results, "readback": discover_info}

# Run the top-level poweronstate command for one host and keep CSV/JSON/table output consistent.
# This is the single-host front door; multi-host rides through batch so we do not grow two different hydras.
def run_poweronstate(args, g, cfg: AppConfig) -> int:
    if not getattr(g, "host", None):
        msg = "Error: provide --host for poweronstate, or use batch poweronstate for multiple hosts."
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": "missing_host", "message": msg})
        else:
            print(msg)
        return EXIT_CONFIG
    if not getattr(args, "list", False) and not getattr(args, "state", None):
        msg = "Error: provide --state on|off|lastknown, or use --list for read-only PowerOnState status."
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": "missing_state", "message": msg})
        else:
            print(msg)
        return EXIT_CONFIG
    try:
        result = _run_poweronstate_list_for_host(g.host, args, g, cfg) if getattr(args, "list", False) else _run_poweronstate_for_host(g.host, args, g, cfg)
    except Exception as exc:
        err = classify_exception(exc, "poweronstate", requested_host=getattr(g, "host", ""))
        if getattr(args, "json", False):
            emit_json(err)
        else:
            print(f"Error: {exc}")
        return exit_code_for_result(err)
    rows = result.get("rows", [])
    action_name = "poweronstate-list" if getattr(args, "list", False) else "poweronstate"
    if getattr(args, "json", False):
        rc = exit_code_for_result(result)
        emit_json({"ok": rc == EXIT_OK, "action": action_name, "exit_code": rc, "summary": summarize_results([result]), "state": result.get("state"), "host": result.get("host"), "results": result.get("results", []), "rows": rows})
    else:
        title = f"Current PowerOnState on {result.get('host')}" if getattr(args, "list", False) else f"PowerOnState {result.get('state')} on {result.get('host')}"
        print_batch_table(title, rows, isatty_color(True), table_mode="full", table_cols=None, table_preset="webui")
        failures = [r for r in result.get("results", []) if not r.get("ok")]
        if failures:
            print("Failures:")
            for item in failures:
                print(f"  outlet {item.get('outlet')}: {item.get('error') or item.get('output') or 'unknown failure'}")
    if getattr(args, "csv", None) and rows:
        _csv_write(args.csv, _csv_rows_from_batch(rows, action=action_name), header_mode=getattr(args, "csv_header", "auto"))
    return exit_code_for_result(result)

# Write utility-command rows to CSV with their own header instead of abusing the outlet table CSV shape.
# CSV headers that lie are how spreadsheets become tiny crime scenes with gridlines.
def _csv_write_dicts(path: str, rows: List[Dict[str, Any]], header: List[str], header_mode: str = "auto") -> None:
    try:
        header = _header_with_nickname(header)
        target, write_header = _csv_target_for_append(path, header, header_mode)
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        with open(target, "a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=header)
            if write_header:
                writer.writeheader()
            for row in rows:
                csv_row = _row_with_nickname(row)
                writer.writerow({key: csv_row.get(key, "") for key in header})
        logger.info("csv: wrote %d utility rows -> %s", len(rows), target)
    except Exception as exc:
        logger.error("csv: failed to write %s: %s", path, exc)

# Keep EN2.0 CLI tokens out of command-injection territory before we hand them to the vendor shell.
# Names with spaces are quoted, but semicolons/newlines get punted because that is how rack goblins get hobbies.
def _cli_safe_token(value: Any, field: str = "value", allow_spaces: bool = True) -> str:
    text = str(value if value is not None else "").strip()
    if not text:
        raise ValueError(f"{field} cannot be blank")
    if any(ch in text for ch in "\r\n;"):
        raise ValueError(f"{field} cannot contain newlines or semicolons")
    if '"' in text:
        raise ValueError(f"{field} cannot contain double quotes")
    if re.search(r"\s", text):
        if not allow_spaces:
            raise ValueError(f"{field} cannot contain spaces")
        return f'"{text}"'
    return text

# Validate vendor delay fields so we reject nonsense before the PDU gets a chance to improvise.
# Manual ranges are boring; boring is perfect when changing power behavior on expensive metal.
def _validate_cli_delay(value: Any, field: str, minimum: int, maximum: int) -> str:
    try:
        number = int(value)
    except Exception:
        raise ValueError(f"{field} must be an integer")
    if number < minimum or number > maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum} seconds")
    return str(number)

# Turn outlet-config args into documented EN2.0 set operations.
# One parsed changes list feeds single-host, multi-host, and batch so we do not birth copy/paste triplets.
def _outlet_config_changes(args) -> List[Tuple[str, str, str]]:
    changes: List[Tuple[str, str, str]] = []
    if getattr(args, "name", None):
        changes.append(("outletname", _cli_safe_token(args.name, "outlet name"), str(args.name).strip()))
    if getattr(args, "poweronstate", None):
        state = _normalize_poweronstate_state(args.poweronstate)
        changes.append(("poweronstate", state, state))
    if getattr(args, "on_delay", None) is not None:
        value = _validate_cli_delay(args.on_delay, "on-delay", 0, 7200)
        changes.append(("ondelay", value, value))
    if getattr(args, "off_delay", None) is not None:
        value = _validate_cli_delay(args.off_delay, "off-delay", 0, 7200)
        changes.append(("offdelay", value, value))
    if getattr(args, "reboot_delay", None) is not None:
        value = _validate_cli_delay(args.reboot_delay, "reboot-delay", 5, 60)
        changes.append(("rebootdelay", value, value))
    if not changes:
        raise ValueError("provide at least one outlet-config change: --name, --poweronstate, --on-delay, --off-delay, or --reboot-delay")
    return changes

# Build one documented outlet config command for the EN2.0 shell.
# Syntax: dev outlet <pduID> <outlet> set <outletname|poweronstate|ondelay|offdelay|rebootdelay> <value>.
def _cli_outlet_config_command(pduid: int, outlet_num: int, setting: str, value: str) -> str:
    return f"dev outlet {int(pduid)} {int(outlet_num)} set {setting} {value}"

# Apply outlet configuration to one host through a single SSH login.
# This keeps host-level parallelism sane while each PDU gets one orderly command stream instead of a login stampede.
def _run_outlet_config_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, pduid, ports, _status, _names, _details, discover_info = _resolve_poweronstate_ports(target_host, args, g, cfg)
    changes = _outlet_config_changes(args)
    command_meta: List[Dict[str, Any]] = []
    commands: List[str] = []
    for outlet_num in ports:
        for setting, cli_value, display_value in changes:
            command = _cli_outlet_config_command(pduid, outlet_num, setting, cli_value)
            commands.append(command)
            command_meta.append({"host": host_ip, "pduid": pduid, "outlet": outlet_num, "setting": setting, "value": display_value, "command": command})
    rows: List[Dict[str, Any]] = []
    try:
        bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
        outputs = bundle.get("outputs", [])
        for meta, item in zip(command_meta, outputs):
            output = str(item.get("output", ""))
            ok = "SUCCESS" in output.upper()
            row = dict(meta)
            row.update({"ok": bool(ok), "message": _cell_text(output or item.get("error") or "", 120)})
            rows.append(row)
    except Exception as exc:
        for meta in command_meta:
            row = dict(meta)
            row.update({"ok": False, "message": str(exc)})
            rows.append(row)
    return {"ok": all(row.get("ok") for row in rows), "requested_host": target_host, "host": host_ip, "pduid": pduid, "ports": ports, "changes": changes, "rows": rows, "readback": discover_info}

# Print outlet-config rows with the shape they actually have instead of pretending they are outlet status rows.
# Honest tables are less glamorous than magic, but they debug better and don't smell like burned plastic.
def _print_outlet_config_rows(title: str, rows: List[Dict[str, Any]]) -> None:
    print_ascii_table(title, ["Host", "PDU", "Outlet", "Setting", "Value", "OK", "Message"], [[r.get("host", ""), r.get("pduid", ""), r.get("outlet", ""), r.get("setting", ""), r.get("value", ""), r.get("ok", ""), r.get("message", "")] for r in rows])

# Run outlet-config for one or many hosts, with checkpoint/progress support like the other fleet tools.
# Multiple hosts are parallelized; one host stays sequential because maxsessions is not a piñata.
def run_outlet_config(args, g, cfg: AppConfig) -> int:
    targets = _resolve_action_hosts(g, args, cfg)
    if not targets:
        return _control_error("Error: provide --host, --hosts, or --host-file for outlet-config.", getattr(args, "json", False), "outlet-config")
    try:
        _outlet_config_changes(args)
    except Exception as exc:
        return _control_error(f"Error: {exc}", getattr(args, "json", False), "outlet-config")
    unit_keys = [f"outlet-config|{h}|{getattr(args, 'port', None)}|{getattr(args, 'all', False)}|{getattr(args, 'name', '')}|{getattr(args, 'poweronstate', '')}|{getattr(args, 'on_delay', '')}|{getattr(args, 'off_delay', '')}|{getattr(args, 'reboot_delay', '')}" for h in targets]
    checkpoint = CheckpointManager("outlet-config", unit_keys, args, g)
    rows_all: List[Dict[str, Any]] = []
    for saved in checkpoint.saved_records():
        if isinstance(saved, dict):
            rows_all.extend(saved.get("rows") or [])
    pending = [(key, host) for key, host in zip(unit_keys, targets) if not checkpoint.should_skip(key)]
    progress = ProgressReporter("outlet-config", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    max_workers = max(1, int(g.parallel if g.parallel is not None else DEFAULT_PARALLEL)) if len(pending) > 1 else 1
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futmap = {ex.submit(_run_outlet_config_for_host, host, args, g, cfg): (key, host) for key, host in pending}
            for fut in as_completed(futmap):
                key, host = futmap[fut]
                try:
                    result = fut.result()
                    rows = result.get("rows", [])
                    rows_all.extend(rows)
                    checkpoint.mark_done(key, {"host": result.get("host", host), "rows": rows, "ok": result.get("ok")})
                    progress.advance(ok=bool(result.get("ok")), detail=f"host={result.get('host', host)} rows={len(rows)}")
                except Exception as exc:
                    row = {"host": host, "pduid": "", "outlet": "", "setting": "", "value": "", "ok": False, "message": str(exc)}
                    rows_all.append(row)
                    checkpoint.mark_done(key, {"host": host, "rows": [row], "ok": False})
                    progress.advance(ok=False, detail=f"host={host} error={_short_exception(exc)}")
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    checkpoint.finish()
    rows_all.sort(key=lambda r: (str(r.get("host", "")), int(r.get("outlet") or 0), str(r.get("setting", ""))))
    ok = all(bool(r.get("ok")) for r in rows_all) if rows_all else False
    rc = exit_code_for_results(rows_all)
    if getattr(args, "json", False):
        emit_json({"ok": rc == EXIT_OK, "action": "outlet-config", "exit_code": rc, "summary": summarize_results(rows_all), "rows": rows_all})
    else:
        _print_outlet_config_rows("Outlet config results", rows_all)
        emit_run_summary(g, "Outlet config run summary", rows_all)
    if getattr(args, "csv", None) and rows_all:
        _csv_write_dicts(args.csv, rows_all, ["host", "pduid", "outlet", "setting", "value", "ok", "command", "message"], getattr(args, "csv_header", "auto"))
    return rc

# Parse outlet group member flags into the vendor's pdu/outlet-list command tail.
# We support the simple --pdu/--outlets path and repeatable --member PDU:OUTLETS for daisy-chain weirdness.
def _outletgroup_member_tail(args, g, cfg: AppConfig) -> str:
    members = []
    for item in getattr(args, "member", None) or []:
        if ":" not in str(item):
            raise ValueError("--member must look like PDU:OUTLETS, for example --member 1:2,4,6")
        pdu_text, outlet_text = str(item).split(":", 1)
        pdu_text = _validate_cli_delay(pdu_text, "member PDU", 1, 999)
        outlet_text = _cli_safe_token(outlet_text, "member outlets", allow_spaces=False)
        members.append((pdu_text, outlet_text))
    if not members:
        defaults = cfg.defaults()
        pduid = getattr(args, "group_pdu", None) or g.pduid or defaults.pduid
        outlet_text = getattr(args, "outlets", None)
        if outlet_text:
            members.append((str(int(pduid)), _cli_safe_token(outlet_text, "outlets", allow_spaces=False)))
    if not members:
        raise ValueError("add/edit requires --outlets with --pdu, or one or more --member PDU:OUTLETS values")
    if len(members) == 1:
        return f"{members[0][0]} {members[0][1]}"
    return " ".join(f"{pdu} {outlets};" for pdu, outlets in members)

# Parse `dev outletgroups list` into id/name rows without pretending every firmware formats tables politely.
# The manual shows a pipe table, but this parser also tolerates simple `1 GroupName` shapes because firmware has jazz hands.
def _parse_outletgroups_list(raw_text: str) -> List[Dict[str, str]]:
    text = _strip_ansi(raw_text or "")
    groups: List[Dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^\|\s*(\d+)\s*\|\s*([^|]+?)\s*$", line)
        if not m:
            m = re.match(r"^(\d+)\s+([A-Za-z0-9_.-]+)\s*$", line)
        if m:
            groups.append({"id": m.group(1).strip(), "name": m.group(2).strip()})
    return groups

# Parse one outletgroup status dump into a name/id/member map suitable for export, clone, or rename.
# This avoids trusting pretty terminal output, because pretty output and parseable output are often mortal enemies.
def _parse_outletgroup_status(raw_text: str) -> Dict[str, Any]:
    text = _strip_ansi(raw_text or "")
    name = ""
    group_id = ""
    members_by_pdu: Dict[int, List[int]] = {}
    m = re.search(r"Group\s+name\s*:\s*([^\r\n]+)", text, re.IGNORECASE)
    if m:
        name = m.group(1).strip()
    m = re.search(r"Group\s+id\s*:\s*(\d+)", text, re.IGNORECASE)
    if m:
        group_id = m.group(1).strip()
    current_pdu: Optional[int] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = re.match(r"^PDU\s+(\d+)\s*:\s*(.*)$", line, re.IGNORECASE)
        if m:
            current_pdu = int(m.group(1))
            payload = m.group(2)
        elif current_pdu is not None and re.search(r"\d+\s*-?\s*(?:Open|Close|On|Off)\b", line, re.IGNORECASE):
            payload = line
        else:
            continue
        outlets = [int(x) for x in re.findall(r"(\d+)\s*-?\s*(?:Open|Close|On|Off)\b", payload, re.IGNORECASE)]
        if outlets:
            bucket = members_by_pdu.setdefault(int(current_pdu), [])
            for outlet in outlets:
                if outlet not in bucket:
                    bucket.append(outlet)
    members = [{"pdu": pdu, "outlets": sorted(outlets)} for pdu, outlets in sorted(members_by_pdu.items())]
    return {"name": name, "id": group_id, "members": members}

# Convert parsed/exported outletgroup members back into the documented CLI tail.
# We sort and de-dupe outlets here so imports do not preserve spreadsheet goblin duplicates.
def _outletgroup_member_tail_from_members(members: List[Dict[str, Any]]) -> str:
    chunks: List[str] = []
    for member in members or []:
        pdu = int(member.get("pdu"))
        outlets = sorted({int(x) for x in member.get("outlets", [])})
        if not outlets:
            continue
        chunks.append((str(pdu), ",".join(str(x) for x in outlets)))
    if not chunks:
        raise ValueError("no outlet group members were found; use --member PDU:OUTLETS if the status output is too weird to parse")
    if len(chunks) == 1:
        return f"{chunks[0][0]} {chunks[0][1]}"
    return " ".join(f"{pdu} {outlets};" for pdu, outlets in chunks)

# Pull group membership from explicit args, or fall back to parsing the current group status before rename.
# This lets rename work like a real rename when status is parseable, with a manual override when firmware speaks soup.
def _outletgroup_members_for_rename(target_host: str, old_group: str, args, g, cfg: AppConfig) -> Tuple[List[Dict[str, Any]], str]:
    if getattr(args, "member", None) or getattr(args, "outlets", None):
        tail = _outletgroup_member_tail(args, g, cfg)
        members = []
        for part in re.findall(r"(\d+)\s+([0-9,]+)", tail):
            members.append({"pdu": int(part[0]), "outlets": [int(x) for x in part[1].split(",") if x]})
        return members, "args"
    safe_group = _cli_safe_token(old_group, "group", allow_spaces=False)
    status_cmd = f"dev outletgroups {safe_group} get status"
    bundle = _run_ssh_cli_commands(target_host, g, cfg, [status_cmd])
    output = str((bundle.get("outputs") or [{}])[0].get("output", ""))
    parsed = _parse_outletgroup_status(output)
    members = parsed.get("members") or []
    if not members:
        raise ValueError("could not parse existing group members; rerun rename with --member PDU:OUTLETS")
    return members, "status"

# Export all outletgroups on one host into a JSON-friendly payload.
# Raw status output is included because when parsers fail, receipts beat wishful thinking.
def _export_outletgroups_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, _alias = cfg.resolve_host_label(target_host)
    list_bundle = _run_ssh_cli_commands(target_host, g, cfg, ["dev outletgroups list"])
    list_output = str((list_bundle.get("outputs") or [{}])[0].get("output", ""))
    group_rows = _parse_outletgroups_list(list_output)
    groups: List[Dict[str, Any]] = []
    commands: List[str] = []
    for row in group_rows:
        ident = row.get("name") or row.get("id")
        if ident:
            commands.append(f"dev outletgroups {_cli_safe_token(ident, 'group', allow_spaces=False)} get status")
    if commands:
        status_bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
        for row, item in zip(group_rows, status_bundle.get("outputs", [])):
            output = str(item.get("output", ""))
            parsed = _parse_outletgroup_status(output)
            groups.append({"id": parsed.get("id") or row.get("id", ""), "name": parsed.get("name") or row.get("name", ""), "members": parsed.get("members") or [], "raw_status": output})
    payload = {"host": host_ip, "requested_host": target_host, "exported_at": datetime.now().isoformat(timespec="seconds"), "groups": groups, "raw_list": list_output}
    return {"ok": True, "host": host_ip, "requested_host": target_host, "action": "export", "group": "", "command": "dev outletgroups list", "output": json.dumps(payload, sort_keys=True), "message": f"exported {len(groups)} groups", "export_data": payload}

# Pick the right host section out of an outletgroups export file.
# Single-host exports use groups at the top; multi-host exports keep each host in a hosts list.
def _select_outletgroup_import_groups(payload: Dict[str, Any], target_host: str, host_ip: str) -> List[Dict[str, Any]]:
    if isinstance(payload.get("groups"), list):
        return payload.get("groups") or []
    for item in payload.get("hosts", []) or []:
        if item.get("host") in {host_ip, target_host} or item.get("requested_host") == target_host:
            return item.get("groups") or []
    if len(payload.get("hosts", []) or []) == 1:
        return (payload.get("hosts") or [{}])[0].get("groups") or []
    raise ValueError(f"no matching import group data for host {target_host}/{host_ip}")

# Import outletgroups from JSON by replaying documented add/edit commands.
# This is intentionally explicit instead of magical restore goo, because group power control is not a place for interpretive dance.
def _import_outletgroups_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    if not getattr(args, "input", None):
        raise ValueError("outletgroups import requires --input export.json")
    host_ip, _alias = cfg.resolve_host_label(target_host)
    with open(args.input, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    groups = _select_outletgroup_import_groups(payload, target_host, host_ip)
    mode = str(getattr(args, "import_mode", "add") or "add").lower()
    commands = []
    for group in groups:
        name = _cli_safe_token(group.get("name") or group.get("id"), "group", allow_spaces=False)
        tail = _outletgroup_member_tail_from_members(group.get("members") or [])
        commands.append(f"dev outletgroups {mode} {name} {tail}")
    if not commands:
        raise ValueError("import file contains no outlet groups for this host")
    bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
    outputs = bundle.get("outputs", [])
    ok = all("SUCCESS" in str(item.get("output", "")).upper() for item in outputs)
    return {"ok": bool(ok), "host": host_ip, "requested_host": target_host, "action": "import", "group": f"{len(commands)} groups", "command": f"import {len(commands)} groups as {mode}", "output": "\n\n".join(str(x.get("output", "")) for x in outputs), "message": f"imported {len(commands)} groups with mode={mode}"}

# Rename a group by cloning its membership to a new name, verifying the new status, then optionally deleting the old one.
# Native CLI rename is not documented, so this wrapper does the safe three-step shuffle instead of forging a fake command.
def _rename_outletgroup_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    host_ip, _alias = cfg.resolve_host_label(target_host)
    old_group = getattr(args, "group", None)
    new_group = getattr(args, "new_group", None)
    if not old_group or not new_group:
        raise ValueError("outletgroups rename requires OLD group plus --new-group NEW")
    members, source = _outletgroup_members_for_rename(target_host, str(old_group), args, g, cfg)
    tail = _outletgroup_member_tail_from_members(members)
    safe_new = _cli_safe_token(new_group, "new group", allow_spaces=False)
    safe_old = _cli_safe_token(old_group, "old group", allow_spaces=False)
    commands = [f"dev outletgroups add {safe_new} {tail}", f"dev outletgroups {safe_new} get status"]
    if not getattr(args, "keep_old", False):
        commands.append(f"dev outletgroups del {safe_old}")
    bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
    outputs = bundle.get("outputs", [])
    ok = bool(outputs) and all("SUCCESS" in str(item.get("output", "")).upper() for item in outputs)
    message = f"renamed {old_group} -> {new_group} using members from {source}"
    if getattr(args, "keep_old", False):
        message += "; old group kept"
    return {"ok": bool(ok), "host": host_ip, "requested_host": target_host, "action": "rename", "group": str(old_group), "new_group": str(new_group), "command": " ; ".join(commands), "output": "\n\n".join(str(x.get("output", "")) for x in outputs), "message": message}

# Build one documented dev outletgroups command.
# The manual gives list/status/add/edit/del/on/off/reboot, while wrapper-only actions branch before this builder.
def _build_outletgroups_command(args, g, cfg: AppConfig) -> Tuple[str, str]:
    action = str(getattr(args, "group_action", "")).strip().lower()
    group = getattr(args, "group", None)
    if action == "list":
        return "dev outletgroups list", ""
    if action in {"export", "import"}:
        return f"outletgroups {action}", ""
    if action == "rename":
        if not group or not getattr(args, "new_group", None):
            raise ValueError("outletgroups rename requires OLD group plus --new-group NEW")
        return f"outletgroups rename {group} {getattr(args, 'new_group', '')}", str(group)
    if action in {"status", "del", "on", "off", "reboot"} and not group:
        raise ValueError(f"outletgroups {action} requires a group name or index")
    if action == "status":
        safe_group = _cli_safe_token(group, "group", allow_spaces=False)
        return f"dev outletgroups {safe_group} get status", str(group)
    if action == "del":
        safe_group = _cli_safe_token(group, "group", allow_spaces=False)
        return f"dev outletgroups del {safe_group}", str(group)
    if action in {"on", "off", "reboot"}:
        safe_group = _cli_safe_token(group, "group", allow_spaces=False)
        return f"dev outletgroups {safe_group} {action}", str(group)
    if action in {"add", "edit"}:
        if not group:
            raise ValueError(f"outletgroups {action} requires a group name or index")
        safe_group = _cli_safe_token(group, "group", allow_spaces=False)
        tail = _outletgroup_member_tail(args, g, cfg)
        return f"dev outletgroups {action} {safe_group} {tail}", str(group)
    raise ValueError(f"unsupported outletgroups action: {action}")

# Run one outletgroups action on one host and keep the raw output around for humans and logs.
# Wrapper actions like rename/export/import get handled here, while simple actions fire one documented CLI command.
def _run_outletgroups_for_host(target_host: str, args, g, cfg: AppConfig) -> Dict[str, Any]:
    action = str(getattr(args, "group_action", "")).strip().lower()
    host_ip, _alias = cfg.resolve_host_label(target_host)
    if action == "export":
        try:
            return _export_outletgroups_for_host(target_host, args, g, cfg)
        except Exception as exc:
            return {"ok": False, "host": host_ip, "requested_host": target_host, "action": action, "group": "", "command": "dev outletgroups list", "output": "", "message": str(exc)}
    if action == "import":
        try:
            return _import_outletgroups_for_host(target_host, args, g, cfg)
        except Exception as exc:
            return {"ok": False, "host": host_ip, "requested_host": target_host, "action": action, "group": "", "command": "import", "output": "", "message": str(exc)}
    if action == "rename":
        try:
            return _rename_outletgroup_for_host(target_host, args, g, cfg)
        except Exception as exc:
            return {"ok": False, "host": host_ip, "requested_host": target_host, "action": action, "group": getattr(args, "group", ""), "new_group": getattr(args, "new_group", ""), "command": "rename", "output": "", "message": str(exc)}
    command, group = _build_outletgroups_command(args, g, cfg)
    try:
        bundle = _run_ssh_cli_commands(target_host, g, cfg, [command])
        output = str((bundle.get("outputs") or [{}])[0].get("output", ""))
        ok = "SUCCESS" in output.upper()
        parsed = {}
        if action == "status":
            parsed = _parse_outletgroup_status(output)
        elif action == "list":
            parsed = {"groups": _parse_outletgroups_list(output)}
        return {"ok": bool(ok), "host": host_ip, "requested_host": target_host, "action": action, "group": group, "command": command, "output": output, "message": _cell_text(output, 180), "parsed": parsed}
    except Exception as exc:
        return {"ok": False, "host": host_ip, "requested_host": target_host, "action": action, "group": group, "command": command, "output": "", "message": str(exc)}

# Print outletgroups rows with enough detail to act without requiring a scrollback archaeology degree.
# The full raw output is still in JSON/logs when --debug-commands or --json wants the whole sandwich.
def _print_outletgroups_rows(title: str, rows: List[Dict[str, Any]]) -> None:
    print_ascii_table(title, ["Host", "Action", "Group", "OK", "Command", "Message"], [[r.get("host", ""), r.get("action", ""), r.get("group", ""), r.get("ok", ""), r.get("command", ""), r.get("message", "")] for r in rows])

# Run outletgroups for one or many hosts with the same parallel/checkpoint manners as the other fleet actions.
# Destructive group actions stay explicit in the command line; no hidden group goblin shortcuts here.
def run_outletgroups(args, g, cfg: AppConfig) -> int:
    targets = _resolve_action_hosts(g, args, cfg)
    if not targets:
        return _control_error("Error: provide --host, --hosts, or --host-file for outletgroups.", getattr(args, "json", False), "outletgroups")
    try:
        _build_outletgroups_command(args, g, cfg)
    except Exception as exc:
        return _control_error(f"Error: {exc}", getattr(args, "json", False), "outletgroups")
    unit_keys = [f"outletgroups|{getattr(args, 'group_action', '')}|{getattr(args, 'group', '')}|{getattr(args, 'new_group', '')}|{h}" for h in targets]
    checkpoint = CheckpointManager("outletgroups", unit_keys, args, g)
    rows: List[Dict[str, Any]] = []
    for saved in checkpoint.saved_records():
        if isinstance(saved, dict):
            rows.extend(saved.get("rows") or [])
    pending = [(key, host) for key, host in zip(unit_keys, targets) if not checkpoint.should_skip(key)]
    progress = ProgressReporter("outletgroups", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    max_workers = max(1, int(g.parallel if g.parallel is not None else DEFAULT_PARALLEL)) if len(pending) > 1 else 1
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futmap = {ex.submit(_run_outletgroups_for_host, host, args, g, cfg): (key, host) for key, host in pending}
            for fut in as_completed(futmap):
                key, host = futmap[fut]
                result = fut.result()
                rows.append(result)
                checkpoint.mark_done(key, {"host": result.get("host", host), "rows": [result], "ok": result.get("ok")})
                progress.advance(ok=bool(result.get("ok")), detail=f"host={result.get('host', host)} action={getattr(args, 'group_action', '')}")
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    checkpoint.finish()
    rows.sort(key=lambda r: (str(r.get("host", "")), str(r.get("group", "")), str(r.get("action", ""))))
    ok = all(bool(r.get("ok")) for r in rows) if rows else False
    if getattr(args, "group_action", "") == "export" and getattr(args, "output", None):
        export_payload = {"version": 1, "action": "outletgroups export", "created_at": datetime.now().isoformat(timespec="seconds"), "hosts": [r.get("export_data") for r in rows if isinstance(r.get("export_data"), dict)]}
        try:
            os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(export_payload, fh, indent=2, sort_keys=True)
            for row in rows:
                row["message"] = f"{row.get('message', '')}; wrote {args.output}" if row.get("ok") else row.get("message", "")
        except Exception as exc:
            rows.append({"ok": False, "host": "", "action": "export", "group": "", "command": "write export", "output": "", "message": str(exc)})
            ok = False
    rc = exit_code_for_results(rows)
    if getattr(args, "json", False):
        payload = {"ok": rc == EXIT_OK, "action": "outletgroups", "exit_code": rc, "summary": summarize_results(rows), "rows": rows}
        if getattr(args, "group_action", "") == "export":
            payload["export"] = {"version": 1, "hosts": [r.get("export_data") for r in rows if isinstance(r.get("export_data"), dict)]}
        emit_json(payload)
    else:
        _print_outletgroups_rows("Outlet group results", rows)
        emit_run_summary(g, "Outlet groups run summary", rows)
        if getattr(args, "group_action", "") == "export" and getattr(args, "output", None):
            print(f"Outlet group export written: {args.output}")
    if getattr(args, "csv", None) and rows:
        _csv_write_dicts(args.csv, rows, ["host", "action", "group", "new_group", "ok", "command", "message", "output"], getattr(args, "csv_header", "auto"))
    return rc

# Describe external dependencies in one place so preflight errors are useful instead of cryptic little doom notes.
# Missing commands should fail before a 222-host run starts, not after progress lines have already learned to disappoint us.
DEPENDENCY_INSTALL_HINTS = {
    "snmpget": "Install Net-SNMP tools, for example: sudo apt install snmp",
    "snmpwalk": "Install Net-SNMP tools, for example: sudo apt install snmp",
    "ssh": "Install the OpenSSH client, for example: sudo apt install openssh-client",
    "ping": "Install iputils-ping, for example: sudo apt install iputils-ping",
    "pexpect": "Install python3-pexpect, for example: sudo apt install python3-pexpect",
}

# Return true when an action/option combination has SNMP inventory lookups in its actual execution path.
def _action_uses_snmp_get(action: str, args, g, cfg: AppConfig) -> bool:
    if action == "snmp-test":
        settings = cfg.snmp_settings(g)
        return not settings.get("disabled") and bool(settings.get("community"))
    if action != "inventory":
        return False
    settings = cfg.snmp_settings(g)
    if settings.get("disabled") or not settings.get("community"):
        return False
    if getattr(args, "snmp_only", False) or getattr(args, "snmp_outlets_csv", None):
        return True
    return bool(settings.get("fallback", True))

# Return true when an action/option combination will walk outlet-level SNMP tables.
def _action_uses_snmp_walk(action: str, args, g, cfg: AppConfig) -> bool:
    if action != "inventory":
        return False
    settings = cfg.snmp_settings(g)
    if settings.get("disabled") or not settings.get("community"):
        return False
    return bool(getattr(args, "snmp_outlets_csv", None))

# Return true when SSH CLI is mandatory for the selected action rather than a best-effort fallback.
def _action_requires_ssh_cli(action: str, args) -> bool:
    if action in {"poweronstate", "outlet-config", "outletgroups", "user", "logs"}:
        return True
    if action == "restart" and str(getattr(args, "method", "redfish") or "redfish").lower() == "cli":
        return True
    if action == "credential-test" and str(getattr(args, "method", "legacy") or "legacy").lower() in {"ssh", "both"}:
        return True
    return False

# Return true when SSH CLI may be used as a fallback or cross-check, so a warning is useful but a hard stop is rude.
def _action_may_use_ssh_cli(action: str, args) -> bool:
    if _action_requires_ssh_cli(action, args):
        return True
    if action == "restart" and str(getattr(args, "method", "redfish") or "redfish").lower() == "auto":
        return True
    if action == "inventory" and not bool(getattr(args, "snmp_only", False)) and not bool(getattr(args, "skip_cli", False)):
        return True
    if action == "health-check" and not bool(getattr(args, "skip_cli", False)):
        return True
    if action in {"on", "off", "reboot", "on_delay", "off_delay", "reboot_delay", "multi", "batch"}:
        return True
    return False

# Build the required and optional dependency lists before any fleet work starts.
def _dependency_plan(action: str, args, g, cfg: AppConfig) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    required: List[Tuple[str, str]] = []
    optional: List[Tuple[str, str]] = []
    if _action_uses_snmp_get(action, args, g, cfg):
        required.append(("command", "snmpget"))
    if _action_uses_snmp_walk(action, args, g, cfg):
        required.append(("command", "snmpwalk"))
    if action == "restart" and bool(getattr(args, "wait_online", False)) and str(getattr(args, "wait_mode", "auto") or "auto").lower() == "ping":
        required.append(("command", "ping"))
    if _action_requires_ssh_cli(action, args):
        required.extend([("python", "pexpect"), ("command", "ssh")])
    elif _action_may_use_ssh_cli(action, args):
        optional.extend([("python", "pexpect"), ("command", "ssh")])
    return required, optional

# Collapse duplicate dependency checks while preserving order, because repeated warnings are just noise wearing a hat.
def _unique_dependency_items(items: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    seen = set()
    out: List[Tuple[str, str]] = []
    for kind, name in items:
        key = (kind, name)
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out

# Decide whether one dependency is available on this system.
def _dependency_available(kind: str, name: str) -> bool:
    if kind == "command":
        return shutil.which(name) is not None
    if kind == "python" and name == "pexpect":
        return pexpect is not None
    return True

# Format dependency rows for JSON/errors without making callers rebuild the same dictionary over and over.
def _dependency_row(kind: str, name: str, required: bool) -> Dict[str, Any]:
    return {
        "name": name,
        "kind": kind,
        "required": bool(required),
        "available": _dependency_available(kind, name),
        "install_hint": DEPENDENCY_INSTALL_HINTS.get(name, "Install this dependency and rerun the command."),
    }

# Check external tools before the command starts, failing for required missing deps and warning for optional fallbacks.
def _preflight_dependencies(action: str, args, g, cfg: AppConfig) -> int:
    required, optional = _dependency_plan(action, args, g, cfg)
    required_rows = [_dependency_row(kind, name, True) for kind, name in _unique_dependency_items(required)]
    optional_rows = [_dependency_row(kind, name, False) for kind, name in _unique_dependency_items(optional)]
    missing_required = [row for row in required_rows if not row["available"]]
    missing_optional = [row for row in optional_rows if not row["available"]]
    wants_json = bool(getattr(args, "json", False))
    if missing_required:
        if wants_json:
            emit_json({"ok": False, "error": "missing required dependencies", "missing_dependencies": missing_required})
        else:
            print(f"Error: missing required dependencies before running {action}.")
            for row in missing_required:
                print(f"  - {row['name']} ({row['kind']}): {row['install_hint']}")
        return 1
    if missing_optional and not wants_json:
        print(f"Warning: optional dependency check before {action} found unavailable fallback tools:", file=sys.stderr)
        for row in missing_optional:
            print(f"  - {row['name']} ({row['kind']}): {row['install_hint']}", file=sys.stderr)
    return 0

# Some actions, like SNMP-only inventory, do not need web/SSH credentials at all.
def _action_needs_auth_prompt(action: str, args) -> bool:
    if action in {"setup", "snmp-test", "join-report"}:
        return False
    if action == "inventory" and bool(getattr(args, "snmp_only", False)):
        return False
    return True


# Assemble the global parser in one spot, but keep top-level help custom and human-readable.
# Argparse still does validation; the man-page text keeps first-run users from needing a decoder ring.
def build_global_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        add_help=False,
        allow_abbrev=False,
        usage=f"{_prog()} [GLOBALS] ACTION [ACTION OPTIONS]",
        description="Enlogic PDU CLI. Run --help for the readable overview or examples for copy/paste recipes.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("-h", "--help", action="store_true", help="Show top-level help. With an action, show help for that action.")
    p.add_argument("--with-examples", action="store_true", help="Include examples with --help or the help action")
    p.add_argument("-c", "--config", help=f"Config file (default: {DEFAULT_CFG_DISPLAY} if present)")
    p.add_argument("-H", "--host", help="Nickname or IP (nickname resolved via [hosts])")
    p.add_argument("-u", "--user", help="Username (defaults to [auth] user)")
    p.add_argument("-P", "--password", help="Password (defaults to [auth] password)")
    p.add_argument("-k", "--insecure", action="store_true", default=None, help="Skip TLS verification")
    p.add_argument("--secure", dest="secure", action="store_true", default=None, help="Verify TLS")
    p.add_argument("-x", "--http", action="store_true", default=None, help="Use HTTP instead of HTTPS")
    p.add_argument("--https", dest="https", action="store_true", default=None, help="Use HTTPS")
    p.add_argument("-d", "--pduid", type=int, help="PDU ID (override)")
    p.add_argument("--low-bank-max", type=int, help="Outlet1 bank size (default 24)")
    p.add_argument("--timeout", type=float, help=f"HTTP timeout seconds; sets both connect/read timeouts unless split flags are provided (default {DEFAULT_TIMEOUT})")
    p.add_argument("--connect-timeout", type=float, help=f"HTTP TCP connect timeout seconds (default {DEFAULT_CONNECT_TIMEOUT})")
    p.add_argument("--read-timeout", type=float, help=f"HTTP read timeout seconds (default {DEFAULT_READ_TIMEOUT})")
    p.add_argument("--retries", type=int, help=f"HTTP retries for retryable transport/server failures (default {DEFAULT_RETRIES})")
    p.add_argument("--backoff", type=float, help=f"HTTP backoff factor (default {DEFAULT_BACKOFF})")
    p.add_argument("--parallel", type=int, help=f"Batch parallelism (default from [defaults] parallel, fallback {DEFAULT_PARALLEL})")
    p.add_argument("--snmp-community", help="Optional SNMP community for inventory fallback fields such as serial, MAC, counts, and ratings")
    p.add_argument("--snmp-version", default=None, help="SNMP version for inventory fallback, usually 2c (default from [snmp] version or 2c)")
    p.add_argument("--snmp-timeout", type=float, default=None, help="SNMP timeout seconds for inventory fallback (default from [snmp] timeout or 1.0)")
    p.add_argument("--snmp-retries", type=int, default=None, help="SNMP retries for inventory fallback (default from [snmp] retries or 0)")
    p.add_argument("--no-snmp", action="store_true", help="Disable SNMP inventory fallback even if [snmp] community is configured")
    p.add_argument("--no-progress", action="store_true", help="Disable live progress/ETA lines for batch-style commands")
    p.add_argument("--progress-interval", type=float, default=0.0, help="Minimum seconds between progress updates after ETA/elapsed exceeds 5 seconds; 0 prints every completed unit after that threshold (default: 0)")
    p.add_argument("--resume", action="store_true", help="Resume a batch-style command from its checkpoint, backing up one completed unit")
    p.add_argument("--resume-latest", action="store_true", help="Resume the newest matching checkpoint for this action")
    p.add_argument("--checkpoint-file", help="Checkpoint/resume file path (default: <checkpoint-dir>/encli_<action>_<hash>.resume.json)")
    p.add_argument("--checkpoint-dir", default=DEFAULT_CHECKPOINT_DIR, help="Directory for generated checkpoints and --resume-latest lookup (default: /tmp)")
    p.add_argument("--no-checkpoint", action="store_true", help="Disable checkpoint writing for batch-style commands")
    p.add_argument("--checkpoint-keep", action="store_true", help="Keep checkpoint file after a successful run for inspection")
    p.add_argument("--log-file", help="Append logs; trace/debug output is mirrored here when trace flags are used")
    p.add_argument("--log-json", action="store_true", help="Write --log-file entries as JSON Lines with host, level, timestamp, and message")
    p.add_argument("--summary-file", help="Write run summary tables to this plain text file")
    p.add_argument("--summary-append", action="store_true", help="Append summaries to --summary-file instead of replacing it at command start")
    p.add_argument("-v", "--verbose", action="count", default=0, help="Increase progress chatter; use -vv for more signs of life")
    p.add_argument("--debug-commands", action="store_true", help="Show commands sent plus response/output summaries")
    p.add_argument("--debug-deep", action="store_true", help="Show deeper request/response and CLI transcript detail")
    p.add_argument("--cli-transcript", action="store_true", help="Show raw SSH CLI session text where CLI helpers are used")
    p.add_argument("--log-sensitive", action="store_true", help="Do not redact obvious secrets in trace logs; use only in protected test logs")
    p.add_argument("--config-help", action="store_true", help="Show config file help and exit")
    p.add_argument("--cleanup-session", action="store_true", help="Delete the session used for this command on exit instead of caching/reusing it")
    p.add_argument("--fresh-session", action="store_true", help="Force a new login instead of reusing a cached session for this host/user")
    p.add_argument("--csv-header", choices=["never", "auto", "always"], default="auto", help="CSV header policy: never write, auto-detect (default), or always write before rows")
    p.add_argument("action", nargs="?", metavar="ACTION", choices=_all_action_choices(), help="Top-level action. Run --help to see descriptions, or 'help ACTION' for action help.")
    return p


# Put together action parser here and hand the caller something ready to use.
def build_action_parser(action: str, raw_argv: List[str], preferred_host: Optional[str] = None) -> argparse.ArgumentParser:
    ap = FriendlyActionParser(action, raw_argv=raw_argv, preferred_host=preferred_host or _example_host())
    ap.description = f"Help for the '{action}' action. Use --with-examples to append examples."
    ap.add_argument("--with-examples", action="store_true", help="Append examples to this action help output")
    if action == "help":
        ap.add_argument("topic", nargs="?", choices=_all_action_choices(), help="Optional action to show help for")
    elif action == "setup":
        ap.add_argument("setup_action", nargs="?", choices=["hosts"], help="Optional setup subcommand; hosts lists configured nicknames and groups")
    elif action == "examples":
        pass
    elif action == "list":
        ap.add_argument("--sort", choices=["outlet","name"], default="outlet")
        ap.add_argument("--no-color", action="store_true")
        selector = ap.add_mutually_exclusive_group(required=False)
        selector.add_argument("--port", "--outlet", dest="port", type=int, help="Show only this outlet number instead of the full table")
        selector.add_argument("--label", help="Show only the outlet whose configured label/name matches this value")
        _add_outlet_table_args(ap)
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append table rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action in ("on","off"):
        mx = ap.add_mutually_exclusive_group(required=True)
        mx.add_argument("--port", nargs="+", type=int, help="One or more outlet numbers")
        mx.add_argument("--all", action="store_true", help="Operate on ALL outlets")
        ap.add_argument("--sort", choices=["outlet","name"], default="outlet")
        ap.add_argument("--no-color", action="store_true")
        _add_outlet_table_args(ap)
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append resulting table rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action in ("reboot","on_delay","off_delay","reboot_delay"):
        ap.add_argument("--port", type=int, required=True)
        ap.add_argument("--no-color", action="store_true")
        _add_outlet_table_args(ap)
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append selected outlet row to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action == "multi":
        ap.add_argument("multi_action", metavar="ACTION", choices=[a.value for a in PowerAction], help="Multi subcommand for one host across several ports: off/on/off_delay/on_delay/reboot/reboot_delay")
        ap.add_argument("-p","--port", nargs="+", type=int, required=True)
        ap.add_argument("--sort", choices=["outlet","name"], default="outlet")
        ap.add_argument("--no-color", action="store_true")
        _add_outlet_table_args(ap)
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append resulting table rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action == "session":
        ap.add_argument("session_action", metavar="SUBCOMMAND", choices=["login", "root", "service-get", "service-set", "list", "count", "get", "delete", "delete-all", "create", "info", "cache"], help="Session subcommand")
        ap.add_argument("cache_action", nargs="?", choices=["show", "clear"], metavar="CACHE-ACTION", help="For session cache: show or clear cached sessions")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for multi-host session commands")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for multi-host session commands")
        ap.add_argument("--session-id", help="Session id or full member URI for get/delete")
        ap.add_argument("--session-timeout", type=int, help="Session timeout for service-set")
        ap.add_argument("--block-timeout", help="Block timeout for service-set; use an integer or 'infinite'")
        ap.add_argument("--payload-json", help="Raw JSON payload override for session create")
        ap.add_argument("--include-current", action="store_true", help="For delete-all, also delete the current command session in the main pass")
        ap.add_argument("--oldest", type=int, help="For delete-all, delete only the N oldest visible sessions")
        ap.add_argument("--warn-at", type=int, default=max(1, SESSION_HARD_LIMIT - 2), help="Warn threshold for session count/info (default: limit-2)")
        ap.add_argument("--no-expand", action="store_true", help="Do not expand member URIs during session info")
        ap.add_argument("--all", action="store_true", help="For session cache clear, clear all cached sessions")
        ap.add_argument("--csv", help="Write session count summary rows to CSV at this path")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "inventory":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for multi-host inventory")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for multi-host inventory")
        ap.add_argument("--skip-cli", action="store_true", help="Skip SSH CLI inventory checks, including documented sys ver and outlet count cross-check")
        ap.add_argument("--snmp-only", action="store_true", help="Use only SNMP inventory collection; skips legacy web, Redfish, SSH CLI, and web credentials")
        ap.add_argument("--snmp-outlets-csv", help="Also write one SNMP outlet-level row per outlet to this CSV path")
        ap.add_argument("--csv", help="Write one inventory row per host to this CSV path")
        ap.add_argument("--csv-header", choices=["auto", "always", "never"], default="auto", help="CSV header behavior for --csv (default: auto)")
        ap.add_argument("--summary-only", action="store_true", help="Print only the end summary instead of the full inventory/detail tables")
        ap.add_argument("--csv-only", action="store_true", help="Write CSV and suppress human table output; useful for cron jobs that hate drama")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "snmp-test":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for SNMP testing")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for SNMP testing")
        ap.add_argument("--csv", help="Write SNMP test rows to this CSV path")
        ap.add_argument("--csv-header", choices=["auto", "always", "never"], default="auto", help="CSV header behavior for --csv (default: auto)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "config":
        ap.add_argument("config_action", metavar="SUBCOMMAND", choices=["network", "dns", "web", "redfish", "ntp", "syslog", "link", "time", "dst"], help="Config subcommand: network, dns, web, redfish, ntp, syslog, link, time, or dst")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for multi-host config commands")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for multi-host config commands")
        ap.add_argument("--csv-input", help="CSV file with a host column plus per-row config values; row values override shared CLI flags for multi-host setup work")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
        ap.add_argument("--all-options", action="store_true", help="Send every documented field for that endpoint, filling unset values with manual defaults from the vendor workflow")
        ap.add_argument("--interface", choices=["eth0", "eth1"], default="eth0", help="Target interface for network/link commands (default: eth0)")
        ap.add_argument("--ip-mode", choices=["ipv4", "ipv6", "both"], help="Network protocol mode for network")
        ap.add_argument("--ipv4-mode", choices=["static", "dhcp"], help="IPv4 address mode for network")
        ap.add_argument("--ip-address", help="Static IPv4 address for network")
        ap.add_argument("--netmask", help="Static IPv4 subnet mask for network")
        ap.add_argument("--gateway", help="Static IPv4 gateway for network")
        ap.add_argument("--ipv6-mode", choices=["static", "auto"], help="IPv6 address mode for network")
        ap.add_argument("--ipv6-address", help="Static IPv6 address for network")
        ap.add_argument("--ipv6-auto-address", help="Auto/discovered IPv6 address field for network")
        ap.add_argument("--prefix-v6", type=int, help="IPv6 prefix length for network")
        ap.add_argument("--gateway-v6", help="IPv6 gateway for network")
        ap.add_argument("--override-server", type=_bool_arg, metavar="BOOL", help="Enable or disable DNS server override for dns")
        ap.add_argument("--override-names", type=_bool_arg, metavar="BOOL", help="Enable or disable hostname/domain override for dns")
        ap.add_argument("--primary-dns", help="Primary DNS server for dns")
        ap.add_argument("--secondary-dns", help="Secondary DNS server for dns")
        ap.add_argument("--hostname", help="Hostname for dns")
        ap.add_argument("--domain-name", help="Domain name for dns")
        ap.add_argument("--http-port", type=int, help="HTTP port for web")
        ap.add_argument("--https-port", type=int, help="HTTPS port for web")
        ap.add_argument("--http-enable", type=_bool_arg, metavar="BOOL", help="Enable or disable HTTP for web")
        ap.add_argument("--https-enable", type=_bool_arg, metavar="BOOL", help="Enable or disable HTTPS for web")
        ap.add_argument("--redfish-enable", type=_bool_arg, metavar="BOOL", help="Enable or disable Redfish for web")
        ap.add_argument("--enabled", type=_bool_arg, metavar="BOOL", help="Generic enable flag for redfish/ntp/syslog/dst")
        ap.add_argument("--port", type=int, help="Port for ntp/syslog")
        ap.add_argument("--server", help="Primary NTP server for ntp/time")
        ap.add_argument("--server2", help="Secondary NTP server for ntp/time")
        ap.add_argument("--address", help="Syslog server address for syslog")
        ap.add_argument("--protocol", choices=["udp", "tcp", "tls"], help="Protocol for syslog")
        ap.add_argument("--speed", choices=["auto", "10100", "1000"], help="Link speed for link: auto, 10100, or 1000")
        ap.add_argument("--timezone-enum", type=int, help="Timezone enum from the vendor manual for time")
        ap.add_argument("--date", help="Date for time, e.g. 2026/04/23 or 260423 depending on what your box accepts")
        ap.add_argument("--time", help="Time for time, e.g. 13:45:00 or 134500")
        ap.add_argument("--time-source", choices=["manual", "ntp"], help="Time source for time: manual or ntp")
        ap.add_argument("--auto-time-adjust", type=_bool_arg, metavar="BOOL", help="Auto time adjust flag for time")
        ap.add_argument("--offset", type=int, choices=[0, 30, 60], help="DST offset minutes for time/dst")
        ap.add_argument("--reset-after", type=_bool_arg, metavar="BOOL", help="Include reset in the time payload on newer firmware")
        ap.add_argument("--seld-pdu", type=int, help="seldPdu value for time on newer firmware")
        ap.add_argument("--s-month", type=int, help="DST start month for dst")
        ap.add_argument("--s-week", type=int, help="DST start week for dst")
        ap.add_argument("--s-day", type=int, help="DST start day for dst")
        ap.add_argument("--s-hour", type=int, help="DST start hour for dst")
        ap.add_argument("--s-minute", type=int, help="DST start minute for dst")
        ap.add_argument("--s-second", type=int, help="DST start second for dst")
        ap.add_argument("--e-month", type=int, help="DST end month for dst")
        ap.add_argument("--e-week", type=int, help="DST end week for dst")
        ap.add_argument("--e-day", type=int, help="DST end day for dst")
        ap.add_argument("--e-hour", type=int, help="DST end hour for dst")
        ap.add_argument("--e-minute", type=int, help="DST end minute for dst")
        ap.add_argument("--e-second", type=int, help="DST end second for dst")
    elif action == "health-check":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        ap.add_argument("--skip-cli", action="store_true", help="Skip SSH CLI outlet readback comparison")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "poweronstate":
        ap.add_argument("--list", action="store_true", help="List current PowerOnState/startup state from 'dev outlet <pduID> status' without changing anything")
        ap.add_argument("--state", choices=["on", "off", "lastknown"], help="Startup state to set over SSH CLI: on, off, or lastknown")
        px = ap.add_mutually_exclusive_group(required=True)
        px.add_argument("--port", nargs="+", type=int, help="Specific outlet number(s) to list/update")
        px.add_argument("--all", action="store_true", help="List/update every outlet discovered from outlet status")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append result rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never", "auto", "always"], default="auto")
    elif action == "credential-test":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        ap.add_argument("--credential", action="append", default=[], help="Credential pair as username:password; repeat this flag for multiple pairs")
        ap.add_argument("--credential-file", help="Text/CSV file with username:password or username,password per line; # comments allowed")
        ap.add_argument("--users", nargs="+", help="Usernames to cross-test with --passwords")
        ap.add_argument("--passwords", nargs="+", help="Passwords to cross-test with --users")
        ap.add_argument("--method", choices=["legacy", "ssh", "both"], default="legacy", help="Login path to test: legacy web login, SSH CLI login, or both (default: legacy)")
        ap.add_argument("--stop-on-success", action="store_true", help="Stop testing remaining credential pairs for a host after the first working combo")
        ap.add_argument("--only-working", action="store_true", help="Show/write only successful credential combinations; summary still counts all attempts")
        ap.add_argument("--show-passwords", action="store_true", help="Print real passwords instead of redacted values; risky, do not use in shared logs")
        ap.add_argument("--keep-verified-sessions", action="store_true", help="Do not delete successful legacy login sessions after verification; default is to clean them up")
        ap.add_argument("--csv", help="Write credential test rows to this CSV path")
        ap.add_argument("--csv-header", choices=["auto", "always", "never"], default="auto", help="CSV header behavior for --csv (default: auto)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "user":
        ap.add_argument("user_action", metavar="SUBCOMMAND", choices=["list", "current", "unlock", "add", "edit", "delete", "roles", "role-add", "role-edit", "role-delete", "session-get", "session-set", "pwdpolicy-get", "pwdpolicy-set"], help="User and role management subcommand over SSH CLI")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        ap.add_argument("--username", help="Username for add/edit/delete/unlock")
        ap.add_argument("--password-new", dest="password_new", help="New password for add/edit")
        ap.add_argument("--confirm-password", help="Password confirmation for add/edit")
        ap.add_argument("--role", choices=["admin", "user", "manager"], help="Built-in role for add/edit")
        ap.add_argument("--role-name", help="Role name for role-add/role-edit/role-delete")
        ap.add_argument("--description", help="Role description for role-add/role-edit")
        ap.add_argument("--admin-required", type=_bool_arg, metavar="BOOL", help="Whether the custom role requires admin privilege")
        ap.add_argument("--allow-retries", type=_bool_arg, metavar="BOOL", help="Allow sign-in retries for session-set")
        ap.add_argument("--retries-allowed", type=int, help="Retry count for session-set")
        ap.add_argument("--session-timeout", type=int, help="Idle/session timeout in minutes for session-set")
        ap.add_argument("--lockout-time", help="Lockout time in minutes or infinite for session-set")
        ap.add_argument("--aging", help="Password aging for pwdpolicy-set, e.g. NeverExpire or 30")
        ap.add_argument("--min-len", type=int, help="Minimum password length for pwdpolicy-set")
        ap.add_argument("--max-len", type=int, help="Maximum password length for pwdpolicy-set")
        ap.add_argument("--require-lower", type=_bool_arg, metavar="BOOL", help="Require lowercase in pwdpolicy-set")
        ap.add_argument("--require-upper", type=_bool_arg, metavar="BOOL", help="Require uppercase in pwdpolicy-set")
        ap.add_argument("--require-numeric", type=_bool_arg, metavar="BOOL", help="Require numeric in pwdpolicy-set")
        ap.add_argument("--require-special", type=_bool_arg, metavar="BOOL", help="Require special char in pwdpolicy-set")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "logs":
        ap.add_argument("logs_action", metavar="SUBCOMMAND", choices=["review", "fetch", "summarize", "catalog-errors"], help="Log review and analysis subcommand")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        ap.add_argument("--kind", choices=["event", "audit", "application", "data"], default="event", help="Log kind")
        ap.add_argument("--remote-path", help="Explicit remote log path, e.g. /system/log/eventlog.txt")
        ap.add_argument("--local-file", help="Review a local log file instead of fetching from the PDU")
        ap.add_argument("--output", help="Save fetched log text to this path for single-host fetch")
        ap.add_argument("--output-dir", help="Save fetched logs under this directory for multi-host fetch")
        ap.add_argument("--tail", type=int, default=100, help="Line count for review output (default: 100)")
        ap.add_argument("--top", type=int, default=20, help="How many recurring/error items to show (default: 20)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "restart":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        ap.add_argument("--method", choices=["redfish", "cli", "auto"], default="redfish", help="Restart path: redfish only, cli only, or auto fallback from Redfish to CLI (default: redfish)")
        ap.add_argument("--command", default="sys rst 1", help="CLI reboot command for --method cli/auto fallback (default: sys rst 1)")
        ap.add_argument("--wait-online", action="store_true", help="After sending restart, wait for the host/service to come back online")
        ap.add_argument("--wait-mode", choices=["auto", "services", "web", "ssh", "ping", "tcp"], default="auto", help="Readiness probe for --wait-online: auto/services requires both web and SSH TCP readiness; ping/tcp are override modes (default: auto)")
        ap.add_argument("--wait-web-port", type=int, default=443, help="Web interface TCP port for --wait-mode auto/services/web (default: 443)")
        ap.add_argument("--wait-ssh-port", type=int, default=22, help="SSH TCP port for --wait-mode auto/services/ssh (default: 22)")
        ap.add_argument("--wait-port", type=int, default=443, help="TCP port for --wait-mode tcp only (default: 443)")
        ap.add_argument("--wait-timeout", type=float, default=300.0, help="Seconds to wait for online after an offline/drop is detected (default: 300)")
        ap.add_argument("--wait-drop-timeout", type=float, default=60.0, help="Seconds to wait for the host/service to drop before declaring it never dropped (default: 60)")
        ap.add_argument("--wait-interval", type=float, default=5.0, help="Seconds between wait probes (default: 5)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "outlet-config":
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for multi-host outlet config")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for multi-host outlet config")
        mx = ap.add_mutually_exclusive_group(required=True)
        mx.add_argument("--port", nargs="+", type=int, help="One or more outlet numbers to configure")
        mx.add_argument("--all", action="store_true", help="Configure every outlet discovered by SSH CLI status")
        ap.add_argument("--name", help="Set outlet name with documented 'set outletname' command")
        ap.add_argument("--poweronstate", choices=["on", "off", "lastknown"], help="Set startup/restore power state")
        ap.add_argument("--on-delay", dest="on_delay", type=int, help="Set on-delay in seconds (0-7200)")
        ap.add_argument("--off-delay", dest="off_delay", type=int, help="Set off-delay in seconds (0-7200)")
        ap.add_argument("--reboot-delay", dest="reboot_delay", type=int, help="Set reboot duration/delay in seconds (5-60)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
        ap.add_argument("--csv", help="Write outlet config result rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action == "outletgroups":
        ap.add_argument("group_action", metavar="SUBCOMMAND", choices=["list", "status", "add", "edit", "rename", "export", "import", "del", "on", "off", "reboot"], help="Outlet group action")
        ap.add_argument("group", nargs="?", help="Group name or index for status/add/edit/rename/del/on/off/reboot")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list for multi-host outlet group actions")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line for multi-host outlet group actions")
        ap.add_argument("--pdu", dest="group_pdu", type=int, help="PDU ID for add/edit when using --outlets (default from --pduid/config)")
        ap.add_argument("--outlets", help="Comma-separated outlets for add/edit on one PDU, e.g. 2,4,6,8")
        ap.add_argument("--member", action="append", help="Repeatable PDU:OUTLETS member for add/edit/rename, e.g. --member 1:2,4 --member 2:1,3")
        ap.add_argument("--new-group", help="New group name for outletgroups rename")
        ap.add_argument("--input", help="JSON file to import, created by outletgroups export")
        ap.add_argument("--output", help="Write outletgroups export JSON to this path")
        ap.add_argument("--import-mode", choices=["add", "edit"], default="add", help="For outletgroups import: add groups or edit existing groups (default: add)")
        ap.add_argument("--keep-old", action="store_true", help="For outletgroups rename: keep old group after adding/verifying new group")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
        ap.add_argument("--csv", help="Write outlet group result rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    elif action == "join-report":
        ap.add_argument("--inventory-csv", required=True, help="CSV written by inventory --csv")
        ap.add_argument("--credential-csv", required=True, help="CSV written by credential-test --csv")
        ap.add_argument("--include", choices=["all", "matched", "inventory", "credentials"], default="all", help="Rows to include: all hosts, only matched hosts, inventory-only/plus matched, or credential-only/plus matched (default: all)")
        ap.add_argument("--table", choices=["summary", "full"], default="summary", help="Human table shape to print (default: summary)")
        ap.add_argument("--csv", help="Write joined rows to this CSV path")
        ap.add_argument("--csv-header", choices=["auto", "always", "never"], default="auto", help="CSV header behavior for --csv (default: auto)")
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of human tables")
    elif action == "batch":
        ap.add_argument("batch_action", metavar="ACTION", choices=["on","off","reboot","on_delay","off_delay","reboot_delay","poweronstate","outlet-config","outletgroups","list"], help="Batch subcommand to run on each host")
        ap.add_argument("--hosts", nargs="+", help="Space-separated host/IP, wildcard, or @group list")
        ap.add_argument("--host-file", dest="host_file", help="File with one host/IP, wildcard, or @group per line")
        bx = ap.add_mutually_exclusive_group(required=False)
        bx.add_argument("--port", nargs="+", type=int, help="Specific outlet number(s) on each host; required for outlet actions except outletgroups")
        bx.add_argument("--all", action="store_true", help="Operate on ALL ports on each host; required for outlet actions except outletgroups")
        ap.add_argument("--sort", choices=["outlet","name"], default="outlet")
        ap.add_argument("--list", action="store_true", help="For batch poweronstate: list current PowerOnState/startup state without changing anything")
        ap.add_argument("--state", choices=["on", "off", "lastknown"], help="For batch poweronstate: sets outlet startup state over SSH CLI")
        ap.add_argument("--name", help="For batch outlet-config: set outlet name")
        ap.add_argument("--poweronstate", choices=["on", "off", "lastknown"], help="For batch outlet-config: set startup/restore power state")
        ap.add_argument("--on-delay", dest="on_delay", type=int, help="For batch outlet-config: set on-delay seconds (0-7200)")
        ap.add_argument("--off-delay", dest="off_delay", type=int, help="For batch outlet-config: set off-delay seconds (0-7200)")
        ap.add_argument("--reboot-delay", dest="reboot_delay", type=int, help="For batch outlet-config: set reboot delay seconds (5-60)")
        ap.add_argument("--group-action", choices=["list", "status", "add", "edit", "rename", "export", "import", "del", "on", "off", "reboot"], help="For batch outletgroups: group operation to run over SSH CLI")
        ap.add_argument("--group", help="For batch outletgroups: group name or index for status/add/edit/rename/del/on/off/reboot")
        ap.add_argument("--new-group", help="For batch outletgroups rename: new group name")
        ap.add_argument("--input", help="For batch outletgroups import: JSON file made by outletgroups export")
        ap.add_argument("--output", help="For batch outletgroups export: write combined JSON export to this path")
        ap.add_argument("--import-mode", choices=["add", "edit"], default="add", help="For outletgroups import: add groups or edit existing groups (default: add)")
        ap.add_argument("--keep-old", action="store_true", help="For outletgroups rename: keep old group after adding/verifying new group")
        ap.add_argument("--pdu", dest="group_pdu", type=int, help="For batch outletgroups add/edit: PDU ID when using --outlets")
        ap.add_argument("--outlets", help="For batch outletgroups add/edit: comma-separated outlets, e.g. 2,4,6,8")
        ap.add_argument("--member", action="append", help="For batch outletgroups add/edit: repeatable PDU:OUTLETS member, e.g. --member 1:2,4")
        ap.add_argument("--no-color", action="store_true")
        _add_outlet_table_args(ap)
        ap.add_argument("--json", action="store_true", help="Emit JSON instead of a human table")
        ap.add_argument("--csv", help="Append aggregated rows to CSV at this path")
        ap.add_argument("--csv-header", choices=["never","auto","always"], default="auto")
    return ap


# Keep Globals fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
@dataclass
# Globals carries parsed top-level flags after argparse has done the shovel work.
# It is intentionally plain so the rest of the script does not need psychic powers.
class Globals:
    config: Optional[str]; host: Optional[str]; user: Optional[str]; password: Optional[str]
    insecure: Optional[bool]; secure: Optional[bool]; http: Optional[bool]; https: Optional[bool]
    pduid: Optional[int]; low_bank_max: Optional[int]; timeout: Optional[float]; connect_timeout: Optional[float]; read_timeout: Optional[float]; retries: Optional[int]
    backoff: Optional[float]; parallel: Optional[int]; log_file: Optional[str]; debug: bool
    snmp_community: Optional[str]; snmp_version: Optional[str]; snmp_timeout: Optional[float]; snmp_retries: Optional[int]; no_snmp: bool
    verbose: int; no_progress: bool; progress_interval: float; debug_commands: bool; debug_deep: bool; cli_transcript: bool; log_sensitive: bool
    summary_file: Optional[str]; summary_append: bool
    csv_header: str; keep_session: bool; fresh_session: bool; no_checkpoint: bool; checkpoint_keep: bool; resume: bool; resume_latest: bool; checkpoint_file: Optional[str]; checkpoint_dir: Optional[str]; table_mode: str; table_cols: Optional[str]; table_preset: Optional[str]; debug_module: Optional[DebugModule] = None


# Do the single host display work here and keep the messy details out of the call site.
def _single_host_display(base: str) -> str:
    return base.split('://', 1)[1] if '://' in base else base

# Keep _is_auth_http_error fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _is_auth_http_error(exc: Exception) -> bool:
    return isinstance(exc, requests.HTTPError) and getattr(getattr(exc, "response", None), "status_code", None) in (401, 403)

# Drop the bad cached cookie, log back in fresh, and get control mode turned back on.
def _refresh_control_cookie(client: PDUClient, user: str, pw: str, cookie: Optional[int]) -> int:
    if cookie is not None:
        _session_cache_drop_if_matches(client.base, user, cookie)
    new_cookie = client.login_cookie(user, pw, fresh=True)
    client.enable_control(new_cookie)
    return new_cookie

# Turn control exceptions into compact table text without losing the useful HTTP status/body crumbs.
# The fallback path needs real error notes, not “oops” wearing a cardboard badge.
def _format_control_exception(exc: BaseException) -> str:
    if isinstance(exc, requests.HTTPError):
        status = getattr(exc.response, "status_code", "?")
        body = getattr(exc.response, "text", "")
        return f"HTTP {status}: {body[:200]}".strip()
    return str(exc)

# Run outlet power actions with one forced re-login if the cached cookie turns out to be bullshit.
# If the web/XHR path dies before per-port work, return failed port rows so CLI fallback can rescue the run.
def _apply_power_actions_with_retry(client: PDUClient, user: str, pw: str, pduid: int, ports: List[int], action: PowerAction, low_max: int, fresh: bool=False) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    cookie: Optional[int] = None
    try:
        cookie = client.login_cookie(user, pw, fresh=fresh, validate_cached=False)
        refreshed = False
        try:
            client.enable_control(cookie)
        except Exception as exc:
            if _is_auth_http_error(exc) and not refreshed:
                cookie = _refresh_control_cookie(client, user, pw, cookie)
                refreshed = True
            else:
                error = _format_control_exception(exc)
                return cookie, [{"port": port, "ok": False, "method": "web_api", "error": f"enable control failed: {error}"} for port in ports]
        results: List[Dict[str, Any]] = []
        for port in ports:
            try:
                ok = bool(client.set_power(cookie, pduid, port, action, low_max))
                results.append({"port": port, "ok": ok, "method": "web_api"})
            except Exception as exc:
                if _is_auth_http_error(exc) and not refreshed:
                    cookie = _refresh_control_cookie(client, user, pw, cookie)
                    refreshed = True
                    try:
                        ok = bool(client.set_power(cookie, pduid, port, action, low_max))
                        results.append({"port": port, "ok": ok, "method": "web_api", "retried": True})
                        continue
                    except Exception as retry_exc:
                        exc = retry_exc
                results.append({"port": port, "ok": False, "method": "web_api", "error": _format_control_exception(exc)})
        return cookie, results
    except Exception as exc:
        error = _format_control_exception(exc)
        return cookie, [{"port": port, "ok": False, "method": "web_api", "error": error} for port in ports]

# Convert normal outlet power actions into documented EN2.0 CLI verbs.
# This is the safety rope when the web/API path faceplants but SSH still answers the door.
def _cli_outlet_power_command(pduid: int, outlet_num: int, action: PowerAction) -> str:
    verb_map = {
        PowerAction.ON: "on",
        PowerAction.OFF: "off",
        PowerAction.REBOOT: "reboot",
        PowerAction.ON_DELAY: "ondelay",
        PowerAction.OFF_DELAY: "offdelay",
        PowerAction.REBOOT_DELAY: "rebootdelay",
    }
    verb = verb_map.get(action)
    if not verb:
        raise ValueError(f"No CLI fallback verb for action {action}")
    return f"dev outlet {int(pduid)} {int(outlet_num)} {verb}"

# Run failed outlet power actions through SSH CLI using the manual's dev outlet syntax.
# One login per host keeps maxsessions from turning into a tiny metal dumpster fire.
def _apply_power_actions_via_cli(target_host: str, g, cfg: AppConfig, pduid: int, ports: List[int], action: PowerAction) -> List[Dict[str, Any]]:
    commands = [_cli_outlet_power_command(pduid, int(port), action) for port in ports]
    bundle = _run_ssh_cli_commands(target_host, g, cfg, commands)
    outputs = bundle.get("outputs", [])
    rows: List[Dict[str, Any]] = []
    for port, command, item in zip(ports, commands, outputs):
        output = str(item.get("output", ""))
        ok = "SUCCESS" in output.upper()
        rows.append({
            "port": int(port),
            "ok": bool(ok),
            "method": "cli_fallback",
            "command": command,
            "message": _cell_text(output or item.get("error") or "", 160),
        })
    if len(rows) < len(ports):
        for port in ports[len(rows):]:
            rows.append({"port": int(port), "ok": False, "method": "cli_fallback", "error": "missing CLI command output"})
    return rows

# Prefer the web/XHR outlet-control path, then fall back to SSH CLI for failed ports.
# Redfish/web firmware oddities happen; this makes the command useful instead of dramatically disappointed.
def _apply_power_actions_with_cli_fallback(target_host: str, client: PDUClient, user: str, pw: str, pduid: int, ports: List[int], action: PowerAction, low_max: int, g, cfg: AppConfig, fresh: bool=False) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    cookie, results = _apply_power_actions_with_retry(client, user, pw, pduid, ports, action, low_max, fresh=fresh)
    failed_ports = [int(r.get("port")) for r in results if not r.get("ok") and r.get("port") not in (None, "")]
    if not failed_ports:
        return cookie, results
    try:
        cli_rows = _apply_power_actions_via_cli(target_host, g, cfg, pduid, failed_ports, action)
        cli_by_port = {int(row.get("port")): row for row in cli_rows}
        merged: List[Dict[str, Any]] = []
        for row in results:
            port = int(row.get("port")) if row.get("port") not in (None, "") else None
            if row.get("ok") or port not in cli_by_port:
                merged.append(row)
                continue
            cli_row = dict(cli_by_port[port])
            web_error = row.get("error") or row.get("message") or "web/API control failed"
            cli_row["web_error"] = web_error
            if cli_row.get("ok"):
                cli_row["message"] = f"CLI fallback ok; web/API failed first: {_cell_text(web_error, 90)}"
            else:
                cli_fail = cli_row.get("error") or cli_row.get("message") or "unknown"
                cli_row["error"] = f"web/API failed: {_cell_text(web_error, 90)}; CLI failed: {_cell_text(cli_fail, 90)}"
            merged.append(cli_row)
        logger.info("%s: CLI fallback attempted for ports=%s", action.value, failed_ports)
        return cookie, merged
    except Exception as exc:
        fallback_error = str(exc)
        for row in results:
            if not row.get("ok"):
                row["cli_fallback_error"] = fallback_error
                row["error"] = f"{row.get('error', 'web/API control failed')}; CLI fallback failed: {fallback_error}"
        logger.error("%s: CLI fallback failed for ports=%s error=%s", action.value, failed_ports, fallback_error)
        return cookie, results

# Keep _host_from_base_url fenced off here so command logic does not sprawl across the file like a drunk octopus.
# Boring, predictable behavior beats clever nonsense every time, even when clever nonsense wears a tiny hard hat.
def _host_from_base_url(base: str) -> str:
    host = re.sub(r"^https?://", "", str(base)).split("/", 1)[0]
    return host.strip()

# Decide whether the outlet readback contains anything better than a wall of UNKNOWN.
def _has_reliable_outlet_readback(status: Dict[int, str], details: Dict[int, Dict[str, Any]]) -> bool:
    if any(str(v).lower() in {"on", "off"} for v in (status or {}).values()):
        return True
    for detail in (details or {}).values():
        if str(detail.get("power_control", "")).lower() in {"on", "off"}:
            return True
    return False

# Strip ANSI escape junk out of CLI text before we try to parse anything useful from it.
def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text or "")

# Parse the CLI outlet status dump into the same row shape the table code already expects.
def _parse_vendor_cli_outlet_status(raw_text: str) -> Tuple[Dict[int, str], Dict[int, str], Dict[int, str], Dict[int, str], Dict[int, Dict[str, Any]]]:
    text = _strip_ansi(raw_text)
    status: Dict[int, str] = {}
    names: Dict[int, str] = {}
    powers: Dict[int, str] = {}
    pfs: Dict[int, str] = {}
    details: Dict[int, Dict[str, Any]] = {}

    table_pat = re.compile(
        r"^\|\s*(\d+)\s*:\s*(.*?)\s*:\s*(Open|Close)\s*:\s*(\d+)\s*:\s*(\d+)\s*:\s*(\d+)\s*:\s*(ON|OFF|LASTKNOWN|LastKnown|Last Known)\s*$",
        re.IGNORECASE | re.MULTILINE,
    )
    for m in table_pat.finditer(text):
        outlet_num = int(m.group(1))
        outlet_name = re.sub(r"\s+", " ", m.group(2)).strip()
        relay_state = m.group(3).strip().lower()
        on_delay = m.group(4).strip()
        off_delay = m.group(5).strip()
        reboot_delay = m.group(6).strip()
        startup = re.sub(r"\s+", "", m.group(7)).upper()
        power_state = "on" if relay_state == "close" else "off"
        names[outlet_num] = outlet_name
        status[outlet_num] = power_state
        _merge_outlet_detail(
            details, outlet_num,
            name=outlet_name,
            power_control=power_state.upper(),
            on_delay=on_delay,
            off_delay=off_delay,
            state_on_startup=startup,
            reboot_duration_s=reboot_delay,
        )

    if not status:
        for m in re.finditer(r"Outlet#\s*(\d+)\s*:\s*(Open|Close)", text, re.IGNORECASE):
            outlet_num = int(m.group(1))
            relay_state = m.group(2).strip().lower()
            power_state = "on" if relay_state == "close" else "off"
            status[outlet_num] = power_state
            names.setdefault(outlet_num, f"OUTLET {outlet_num}")
            _merge_outlet_detail(details, outlet_num, name=names[outlet_num], power_control=power_state.upper())

    for outlet_num in status:
        names.setdefault(outlet_num, f"OUTLET {outlet_num}")
        _merge_outlet_detail(details, outlet_num, name=names[outlet_num], power_control=status[outlet_num].upper())
    return status, names, powers, pfs, details

# Fall back to the vendor SSH CLI when Redfish readback is busted but control still works.
def _vendor_cli_fetch_metric_maps(client: PDUClient, host: str, user: str, pw: str, pduid: int) -> Tuple[Dict[int, str], Dict[int, str], Dict[int, str], Dict[int, str], Dict[int, Dict[str, Any]], Optional[str]]:
    if pexpect is None:
        return {}, {}, {}, {}, {}, "SSH CLI fallback unavailable because the pexpect module is not installed."
    ssh_argv = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
        "-o", "LogLevel=ERROR", "-o", f"ConnectTimeout={max(5, int(round(client.timeout)))}",
        f"{user}@{host}",
    ]
    prompt_re = r"EN[0-9.]+>"
    child = None
    try:
        client._dbg(f"vendor CLI fallback over SSH to {host}")
        trace_event("ssh spawn", " ".join(ssh_argv), level=1)
        child = pexpect.spawn(ssh_argv[0], ssh_argv[1:], encoding="utf-8", timeout=max(5, int(round(client.timeout))))
        for _ in range(10):
            idx = child.expect([r"(?i)are you sure you want to continue connecting", r"(?i)(?:password|passphrase).*:", prompt_re, r"[$#] ?", pexpect.EOF, pexpect.TIMEOUT])
            if idx == 0:
                cli_transcript_event('send', 'yes')
                child.sendline("yes")
                continue
            if idx == 1:
                cli_transcript_event('send', '<password>')
                child.sendline(pw)
                continue
            if idx in (2, 3):
                break
            if idx == 4:
                return {}, {}, {}, {}, {}, "SSH CLI fallback closed before a prompt was ready."
            if idx == 5:
                return {}, {}, {}, {}, {}, "SSH CLI fallback timed out waiting for the prompt."
        cli_cmd = f"dev outlet {pduid} status"
        trace_event("cli command", f"{host}: {cli_cmd}", level=1)
        cli_transcript_event('send', cli_cmd)
        child.sendline(cli_cmd)
        idx = child.expect([prompt_re, r"[$#] ?", pexpect.EOF, pexpect.TIMEOUT])
        raw = child.before or ""
        cli_transcript_event('recv', raw)
        if idx == 3:
            return {}, {}, {}, {}, {}, "SSH CLI fallback timed out while reading outlet status."
        status, names, powers, pfs, details = _parse_vendor_cli_outlet_status(raw)
        if not _has_reliable_outlet_readback(status, details):
            trimmed = re.sub(r"\s+", " ", _strip_ansi(raw)).strip()
            preview = trimmed[:160] + ("…" if len(trimmed) > 160 else "")
            return {}, {}, {}, {}, {}, f"SSH CLI fallback returned no parseable outlet status. Output preview: {preview}"
        return status, names, powers, pfs, details, None
    except Exception as exc:
        return {}, {}, {}, {}, {}, f"SSH CLI fallback failed: {exc}"
    finally:
        if child is not None:
            try:
                cli_transcript_event('send', 'exit')
                child.sendline("exit")
            except Exception:
                pass
            try:
                child.close(force=True)
            except Exception:
                pass

# Read outlet data with one Redfish enable retry, then fall back to the vendor CLI if needed.
def _fetch_metric_maps_with_redfish_recovery(client: PDUClient, pduid: int, auth: HTTPBasicAuth, user: str, pw: str):
    host = _host_from_base_url(client.base)
    last_message = "No reliable Redfish outlet data parsed."

    status, names, powers, pfs = client.fetch_metric_maps(pduid, auth)
    details = getattr(client, '_last_outlet_detail_maps', {})
    if _has_reliable_outlet_readback(status, details):
        info = {"source": "redfish", "reliable": True, "redfish_auto_enabled": False, "vendor_fallback": False, "message": ""}
        client._last_outlet_read_info = info
        return status, names, powers, pfs, info

    try:
        client._dbg("no reliable Redfish outlet data parsed; trying to enable Redfish and retry once")
        _auto_enable_redfish(client, user, pw)
        status2, names2, powers2, pfs2 = client.fetch_metric_maps(pduid, auth)
        details2 = getattr(client, '_last_outlet_detail_maps', {})
        if _has_reliable_outlet_readback(status2, details2):
            info = {"source": "redfish", "reliable": True, "redfish_auto_enabled": True, "vendor_fallback": False, "message": ""}
            client._last_outlet_read_info = info
            return status2, names2, powers2, pfs2, info
        last_message = "Redfish outlet GET still returned no usable data after auto-enabling Redfish once."
    except Exception as exc:
        last_message = f"Redfish enable/retry failed: {exc}"
        client._dbg(f"auto enable redfish retry failed: {exc}")

    v_status, v_names, v_powers, v_pfs, v_details, v_error = _vendor_cli_fetch_metric_maps(client, host, user, pw, pduid)
    if _has_reliable_outlet_readback(v_status, v_details):
        client._last_outlet_detail_maps = v_details
        info = {"source": "vendor_cli", "reliable": True, "redfish_auto_enabled": "Redfish outlet GET still" in last_message or last_message.startswith("Redfish enable/retry failed"), "vendor_fallback": True, "message": ""}
        client._last_outlet_read_info = info
        return v_status, v_names, v_powers, v_pfs, info

    info = {"source": "none", "reliable": False, "redfish_auto_enabled": "Redfish outlet GET still" in last_message or last_message.startswith("Redfish enable/retry failed"), "vendor_fallback": bool(v_error), "message": v_error or last_message}
    client._last_outlet_read_info = info
    return status, names, powers, pfs, info

# Pull one outlet table snapshot together and stash readback metadata on the client for the caller.
def fetch_table_for(g, cfg: AppConfig, user: str, pw: str, sort_order: str = "outlet"):
    host_ip, nick = cfg.resolve_host_label(g.host)
    defaults = cfg.defaults()
    pduid_lookup = cfg.pduid_map().get(g.host) or cfg.pduid_map().get(str(g.host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
    base = f"{'http' if (g.http if g.http is not None else defaults.http) else 'https'}://{host_ip}"
    client = _build_client(base, g, defaults)
    auth = HTTPBasicAuth(user, pw)
    label = client.pdu_display(pduid, auth, override=nick or host_ip)
    status, names, powers, pfs, info = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
    details = getattr(client, '_last_outlet_detail_maps', {})
    order = sorted(status) if sort_order == "outlet" else sorted(status, key=lambda n: (names.get(n, "").lower(), n))
    rows = [_outlet_row_tuple(n, status, names, details) for n in order]
    client._last_outlet_read_info = info
    return base, label, pduid, client, auth, rows, status, names, powers, pfs

# Explain dead readback clearly instead of printing a decorative table full of UNKNOWN.
def _print_readback_unavailable(label: str, base: str, info: Dict[str, Any]) -> None:
    print(f"\nPDU: {label}  ({base})\n")
    msg = info.get("message") or "No reliable outlet status source responded on this host."
    print(f"Readback unavailable: {msg}\n")

# Show list output, but stop cleanly when the box refuses to hand back any usable outlet data.
def run_list(args, g, cfg: AppConfig) -> int:
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        if args.json:
            err = make_error("config_error", "missing_credentials", operation="list", exit_code=EXIT_CONFIG)
            emit_json(err)
        else:
            print("Error: provide --user/--password or add [auth] to config.")
            _print_examples_for("list", g.host)
        return EXIT_CONFIG
    if not g.host:
        if args.json:
            err = make_error("config_error", "missing_host", operation="list", exit_code=EXIT_CONFIG)
            emit_json(err)
        else:
            print("Error: --host is required.")
            _print_examples_for("list", g.host)
        return EXIT_CONFIG

    base, label, _, client, _, rows, status, names, powers, pfs = fetch_table_for(g, cfg, user, pw, args.sort)
    details = getattr(client, '_last_outlet_detail_maps', {})
    info = getattr(client, '_last_outlet_read_info', {"reliable": True, "message": ""})
    selector_port = getattr(args, "port", None)
    selector_label = getattr(args, "label", None)
    selected_port = find_port(status, names, port=selector_port, label=selector_label) if info.get("reliable") and (selector_port is not None or selector_label) else None
    table_rows = [_outlet_row_tuple(selected_port, status, names, details)] if selected_port else rows
    selector_used = selector_port is not None or bool(selector_label)

    if args.json:
        if selector_used:
            payload = {"ok": bool(selected_port), "pdu": label, "host": g.host, "base": base, "readback": info, "selector": {"port": selector_port, "label": selector_label}, "outlet": (_json_row_from_table(table_rows, action="list")[0] if selected_port else None)}
            if not selected_port and info.get("reliable"):
                payload["error"] = "not_found"
                payload["known"] = [{"n": k, "name": v} for k, v in sorted(names.items())]
        else:
            payload = {"ok": True, "pdu": label, "host": g.host, "base": base, "readback": info, "outlets": (_json_row_from_table(rows, action="list") if info.get("reliable") else [])}
        emit_json(payload)
    else:
        if info.get("reliable"):
            display_host = _single_host_display(base)
            if selector_used and not selected_port:
                print("No matching outlet (by number or label).")
                print("\nKnown outlets (num : label):")
                for k in sorted(names):
                    print(f"  {k:02d} : {names[k]}")
                _print_examples_for("list", g.host)
            else:
                title = "Selected outlet" if selector_used else f"PDU: {label}  ({base})"
                print_table(title, table_rows, isatty_color(not args.no_color), host=display_host, table_mode=args.table_mode, table_cols=args.table_cols, table_preset=getattr(args, 'table_preset', None))
        else:
            _print_readback_unavailable(label, base, info)
    if args.csv and info.get("reliable") and (not selector_used or selected_port):
        _csv_write(args.csv, _csv_rows_from_table(base, label, table_rows, action="list"), header_mode=args.csv_header)
    logger.info("list: host=%s rows=%d reliable=%s source=%s selector=%s", g.host, len(table_rows), info.get("reliable"), info.get("source"), {"port": selector_port, "label": selector_label})
    return EXIT_OK if (not selector_used or bool(selected_port)) else EXIT_FAILED

# Apply outlet power changes, but do not print a fake table when the readback side is still dead.
def run_on_off(args, g, cfg: AppConfig, action: PowerAction) -> int:
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        return _control_error("Error: provide --user/--password or add [auth] to config.", args.json, action.value)
    if not g.host:
        return _control_error("Error: --host is required.", args.json, action.value)
    host_ip, alias = cfg.resolve_host_label(g.host)
    defaults = cfg.defaults()
    pduid_lookup = cfg.pduid_map().get(g.host) or cfg.pduid_map().get(str(g.host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
    low_max = g.low_bank_max if g.low_bank_max is not None else defaults.low_bank_max
    base = f"{'http' if (g.http if g.http is not None else defaults.http) else 'https'}://{host_ip}"
    client = _build_client(base, g, defaults)
    auth = HTTPBasicAuth(user, pw)
    if args.all:
        try:
            status, _, _, _, info0 = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
            ports_to_change = sorted(status.keys()) if info0.get("reliable") else list(range(1, low_max * 2 + 1))
        except Exception as e:
            return _control_error(f"Error discovering ports for --all: {e}", args.json, action.value)
    else:
        ports_to_change = args.port or []
    cookie = None
    try:
        cookie, results = _apply_power_actions_with_cli_fallback(g.host, client, user, pw, pduid, ports_to_change, action, low_max, g, cfg, fresh=getattr(g, "fresh_session", False))
        label = client.pdu_display(pduid, auth, override=host_ip)
        status2, names2, powers2, pfs2, info = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
        details2 = getattr(client, '_last_outlet_detail_maps', {})
        order = sorted(status2) if args.sort == "outlet" else sorted(status2, key=lambda n: (names2.get(n, "").lower(), n))
        table_rows = [_outlet_row_tuple(n, status2, names2, details2) for n in order]
        if args.json:
            date_str, time_str = now_date_time()
            emit_json({"ok": all(bool(r.get("ok")) for r in results), "action": action.value, "date": date_str, "time": time_str, "host": g.host, "pdu": label, "base": base, "ports": results, "readback": info, "outlets": (_json_row_from_table(table_rows, action=action.value) if info.get("reliable") else [])})
        else:
            ok_ports = [r["port"] for r in results if r.get("ok")]
            fail_ports = [r for r in results if not r.get("ok")]
            print(f"Action '{action.value}' applied. Success on ports: {ok_ports or 'none'}")
            if fail_ports:
                for r in fail_ports:
                    print(f"  Port {r['port']}: ERROR {r.get('error', 'unknown')}")
            if info.get("reliable"):
                display_host = _single_host_display(base)
                print_table(f"PDU: {label}  ({base})", table_rows, isatty_color(not args.no_color), host=display_host, table_mode=args.table_mode, table_cols=args.table_cols, table_preset=getattr(args, 'table_preset', None))
                if ok_ports:
                    sel = [_outlet_row_tuple(p, status2, names2, details2) for p in ok_ports if p in status2]
                    if sel:
                        print_table("Selected outlet(s)", sel, isatty_color(not args.no_color), host=display_host, table_mode=args.table_mode, table_cols=args.table_cols, table_preset=getattr(args, 'table_preset', None))
            else:
                print(f"Readback unavailable: {info.get('message') or 'No reliable outlet status source responded.'}\n")
        if args.csv and info.get("reliable"):
            result_by = {r["port"]: r.get("ok") for r in results}
            _csv_write(args.csv, _csv_rows_from_table(base, label, table_rows, action=action.value, result_by_port=result_by), header_mode=args.csv_header)
        logger.info("%s: host=%s changed=%d reliable=%s source=%s", action.value, g.host, sum(1 for r in results if r.get("ok")), info.get("reliable"), info.get("source"))
        return exit_code_for_results(results)
    except requests.HTTPError as e:
        if args.json:
            err = classify_exception(e, action.value, host=host_ip, nickname=alias or "")
            emit_json(err)
        else:
            print(f"HTTP {e.response.status_code}: {e.response.reason}\n{e.response.text[:800]}")
        logger.error("%s: HTTP %s", action.value, getattr(e.response, "status_code", "?"))
        return exit_code_for_result(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
    except Exception as e:
        if args.json:
            emit_json(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
        else:
            print(f"Error: {e}")
        logger.error("%s: error %s", action.value, e)
        return exit_code_for_result(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
    finally:
        if cookie is not None and not g.keep_session:
            cleanup = _cleanup_current_session(client, user, pw, cookie)
            logger.info("%s: cleanup=%s", action.value, cleanup)

# Apply single-port actions and keep the post-action display honest when the readback path is dead.
def run_single_port(args, g, cfg: AppConfig, action: PowerAction) -> int:
    user, pw = cfg.get_auth(g.user, g.password)
    if not user or not pw:
        return _control_error("Error: provide --user/--password or add [auth] to config.", args.json, action.value)
    if not g.host:
        return _control_error("Error: --host is required.", args.json, action.value)
    if args.port is None:
        return _control_error("Error: --port is required.", args.json, action.value)
    host_ip, alias = cfg.resolve_host_label(g.host)
    defaults = cfg.defaults()
    pduid_lookup = cfg.pduid_map().get(g.host) or cfg.pduid_map().get(str(g.host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
    pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
    low_max = g.low_bank_max if g.low_bank_max is not None else defaults.low_bank_max
    base = f"{'http' if (g.http if g.http is not None else defaults.http) else 'https'}://{host_ip}"
    client = _build_client(base, g, defaults)
    auth = HTTPBasicAuth(user, pw)
    cookie = None
    try:
        cookie, results = _apply_power_actions_with_cli_fallback(g.host, client, user, pw, pduid, [args.port], action, low_max, g, cfg, fresh=getattr(g, "fresh_session", False))
        if results and not results[0].get("ok"):
            raise RuntimeError(results[0].get("error", "power action failed"))
        label = client.pdu_display(pduid, auth, override=host_ip)
        status2, names2, powers2, pfs2, info = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
        details2 = getattr(client, '_last_outlet_detail_maps', {})
        table_rows = [_outlet_row_tuple(args.port, status2, names2, details2)] if info.get("reliable") else []
        if args.json:
            date_str, time_str = now_date_time()
            emit_json({"ok": True, "action": action.value, "date": date_str, "time": time_str, "host": g.host, "pdu": label, "base": base, "readback": info, "outlet": (_json_row_from_table(table_rows, action=action.value)[0] if table_rows else None)})
        else:
            print(f"Action '{action.value}' applied to port {args.port}.")
            if info.get("reliable"):
                print_table(f"PDU: {label}  ({base})", table_rows, isatty_color(not args.no_color), host=_single_host_display(base), table_mode=args.table_mode, table_cols=args.table_cols, table_preset=getattr(args, 'table_preset', None))
            else:
                print(f"Readback unavailable: {info.get('message') or 'No reliable outlet status source responded.'}\n")
        if args.csv and table_rows:
            _csv_write(args.csv, _csv_rows_from_table(base, label, table_rows, action=action.value), header_mode=args.csv_header)
        logger.info("%s: host=%s port=%s reliable=%s source=%s", action.value, g.host, args.port, info.get("reliable"), info.get("source"))
        return exit_code_for_results(results)
    except requests.HTTPError as e:
        if args.json:
            emit_json(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
        else:
            print(f"HTTP {e.response.status_code}: {e.response.reason}\n{e.response.text[:800]}")
        logger.error("%s: HTTP %s", action.value, getattr(e.response, "status_code", "?"))
        return exit_code_for_result(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
    except Exception as e:
        if args.json:
            emit_json(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
        else:
            print(f"Error: {e}")
        logger.error("%s: error %s", action.value, e)
        return exit_code_for_result(classify_exception(e, action.value, host=host_ip, nickname=alias or ""))
    finally:
        if cookie is not None and not g.keep_session:
            cleanup = _cleanup_current_session(client, user, pw, cookie)
            logger.info("%s: cleanup=%s", action.value, cleanup)

# Run one batch host and hand back either real rows or a clean reason why readback was unavailable.
# CLI-native subcommands jump straight to SSH so Redfish cannot trip over its shoelaces first.
def _batch_worker(host: str, args, g, cfg: AppConfig):
    if getattr(args, "batch_action", "") == "outletgroups":
        og_result = _run_outletgroups_for_host(host, args, g, cfg)
        return host, [og_result], {"ok": bool(og_result.get("ok")), "method": "cli", "results": [og_result]}
    defaults = cfg.defaults()
    client = None
    user = pw = ''
    cookie = None
    try:
        host_ip, _ = cfg.resolve_host_label(host)
        pduid_lookup = cfg.pduid_map().get(host) or cfg.pduid_map().get(str(host).lower()) or cfg.pduid_map().get(host_ip) or cfg.pduid_map().get(str(host_ip).lower())
        pduid = g.pduid if g.pduid is not None else (pduid_lookup or defaults.pduid)
        base = f"{'http' if (g.http if g.http is not None else defaults.http) else 'https'}://{host_ip}"
        client = _build_client(base, g, defaults)
        user, pw = cfg.get_auth(g.user, g.password)
        if not user or not pw:
            return host, [], {"ok": False, "error": "missing_credentials"}
        auth = HTTPBasicAuth(user, pw)
        status, names, powers, pfs, info = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
        details = getattr(client, '_last_outlet_detail_maps', {})
        rows = []
        if args.batch_action == "poweronstate":
            if not getattr(args, "state", None) and not getattr(args, "list", False):
                return host, [], {"ok": False, "error": "batch poweronstate requires --state on|off|lastknown, or --list"}
            ps_result = _run_poweronstate_list_for_host(host, args, g, cfg) if getattr(args, "list", False) else _run_poweronstate_for_host(host, args, g, cfg)
            return host, ps_result.get("rows", []), {"ok": bool(ps_result.get("ok")), "results": ps_result.get("results", []), "readback": ps_result.get("readback", {}), "state": ps_result.get("state"), "list": getattr(args, "list", False)}
        if args.batch_action == "outlet-config":
            oc_result = _run_outlet_config_for_host(host, args, g, cfg)
            oc_rows = [dict(r, host=oc_result.get("host", host)) for r in oc_result.get("rows", [])]
            return host, oc_rows, {"ok": bool(oc_result.get("ok")), "results": oc_rows}
        if args.batch_action == "list":
            if not info.get("reliable"):
                return host, [], {"ok": False, "error": info.get("message") or "readback_unavailable"}
            if args.all:
                ports = sorted(status.keys())
            elif args.port:
                ports = sorted(set(args.port))
            else:
                return host, [], {"ok": False, "error": "missing --all or --port"}
            for p in ports:
                rows.append((host_ip,) + _outlet_row_tuple(p, status, names, details))
            return host, rows, {"ok": True, "readback": info}
        if args.all:
            target_ports = sorted(status.keys()) if info.get("reliable") else list(range(1, defaults.low_bank_max * 2 + 1))
        elif args.port:
            target_ports = sorted(set(args.port))
        else:
            return host, [], {"ok": False, "error": "missing --all or --port"}
        action = PowerAction(args.batch_action)
        cookie, results = _apply_power_actions_with_cli_fallback(host, client, user, pw, pduid, target_ports, action, defaults.low_bank_max, g, cfg, fresh=getattr(g, "fresh_session", False))
        status2, names2, powers2, pfs2, info2 = _fetch_metric_maps_with_redfish_recovery(client, pduid, auth, user, pw)
        details2 = getattr(client, '_last_outlet_detail_maps', {})
        if info2.get("reliable"):
            emit_ports = sorted(status2.keys()) if args.all else target_ports
            for p in emit_ports:
                rows.append((host_ip,) + _outlet_row_tuple(p, status2, names2, details2))
        return host, rows, {"ok": all(bool(r.get("ok")) for r in results), "results": results, "readback": info2}
    except Exception as e:
        host_ip, alias = cfg.resolve_host_label(host)
        return host, [], classify_exception(e, "batch", requested_host=host, host=host_ip, nickname=alias or "")
    finally:
        if client is not None and user and pw and cookie is not None and not g.keep_session:
            cleanup = _cleanup_current_session(client, user, pw, cookie)
            logger.info("batch_worker: host=%s cleanup=%s", host, cleanup)


# Validate batch arguments once up front so every host does not repeat the same forehead slap.
# Outletgroups is CLI-native and does not need --port/--all; regular outlet actions still do.
def _validate_batch_args(args, g, cfg: AppConfig) -> Optional[str]:
    action = getattr(args, "batch_action", "")
    if action == "outletgroups":
        if not getattr(args, "group_action", None):
            return "batch outletgroups requires --group-action list|status|add|edit|rename|export|import|del|on|off|reboot"
        try:
            _build_outletgroups_command(args, g, cfg)
        except Exception as exc:
            return str(exc)
        return None
    if action == "poweronstate" and not getattr(args, "state", None) and not getattr(args, "list", False):
        return "batch poweronstate requires --state on|off|lastknown, or --list for read-only status"
    if action == "outlet-config":
        try:
            _outlet_config_changes(args)
        except Exception as exc:
            return str(exc)
    if not getattr(args, "all", False) and not getattr(args, "port", None):
        return f"batch {action} requires --port or --all"
    return None

# Batch output should show real rows when we have them and plain-English failures when we do not.
def run_batch(args, g, cfg: AppConfig) -> int:
    targets = []
    if args.hosts:
        targets.extend(args.hosts)
    if args.host_file:
        try:
            targets.extend(_load_hosts_from_file(args.host_file))
        except Exception as e:
            return _control_error(f"Error reading --host-file: {e}", args.json, "batch")
    if not targets:
        return _control_error("Error: provide --hosts or --host-file.", args.json, "batch")
    targets = _dedupe_hosts_by_config(targets, cfg)
    batch_error = _validate_batch_args(args, g, cfg)
    if batch_error:
        return _control_error(f"Error: {batch_error}", args.json, "batch")
    batch_fingerprint = "|".join(str(x) for x in [args.batch_action, getattr(args, "port", None), getattr(args, "all", False), getattr(args, "list", False), getattr(args, "state", ""), getattr(args, "name", ""), getattr(args, "poweronstate", ""), getattr(args, "on_delay", ""), getattr(args, "off_delay", ""), getattr(args, "reboot_delay", ""), getattr(args, "group_action", ""), getattr(args, "group", ""), getattr(args, "new_group", ""), getattr(args, "input", ""), getattr(args, "output", ""), getattr(args, "import_mode", ""), getattr(args, "keep_old", False), getattr(args, "group_pdu", ""), getattr(args, "outlets", ""), getattr(args, "member", "")])
    unit_keys = [f"batch|{batch_fingerprint}|{h}" for h in targets]
    checkpoint = CheckpointManager(f"batch-{args.batch_action}", unit_keys, args, g)
    rows_all = []
    host_meta = {}
    for saved in checkpoint.saved_records():
        if isinstance(saved, dict):
            host_key = saved.get("host") or saved.get("host_key")
            saved_rows = saved.get("rows") or []
            rows_all.extend([tuple(r) if isinstance(r, list) else r for r in saved_rows])
            if host_key:
                host_meta[host_key] = saved.get("meta") or {}
    pending = [(key, h) for key, h in zip(unit_keys, targets) if not checkpoint.should_skip(key)]
    progress = ProgressReporter(f"batch {args.batch_action}", len(pending), enabled=_progress_enabled(args, g, len(pending)), interval=getattr(g, "progress_interval", 0.0))
    max_workers = g.parallel if g.parallel is not None else DEFAULT_PARALLEL
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futmap = {ex.submit(_batch_worker, h, args, g, cfg): (key, h) for key, h in pending}
            for fut in as_completed(futmap):
                key, h = futmap[fut]
                try:
                    host_key, rows, meta = fut.result()
                    rows_all.extend(rows)
                    host_meta[host_key] = meta
                    checkpoint.mark_done(key, {"host": host_key, "rows": [list(r) if isinstance(r, tuple) else r for r in rows], "meta": meta})
                    progress.advance(ok=bool(meta.get("ok")), detail=f"host={host_key} rows={len(rows)}")
                except Exception as e:
                    host_ip, alias = cfg.resolve_host_label(h)
                    host_meta[h] = classify_exception(e, "batch worker", requested_host=h, host=host_ip, nickname=alias or "")
                    checkpoint.mark_done(key, {"host": h, "rows": [], "meta": host_meta[h]})
                    progress.advance(ok=False, detail=f"host={h} error={_short_exception(e)}")
    except KeyboardInterrupt:
        checkpoint.abort()
        return EXIT_INTERRUPTED
    checkpoint.finish()
    if args.batch_action == "outlet-config":
        dict_rows = [r for r in rows_all if isinstance(r, dict)]
        dict_rows.sort(key=lambda r: (str(r.get("host", "")), int(r.get("outlet") or 0), str(r.get("setting", ""))))
        batch_rc = exit_code_for_results(host_meta.values())
        if args.json:
            emit_json({"ok": batch_rc == EXIT_OK, "action": args.batch_action, "exit_code": batch_rc, "summary": summarize_results(host_meta.values()), "rows": dict_rows, "hosts": host_meta})
        else:
            _print_outlet_config_rows("Batch outlet-config", dict_rows)
            failures = {h: r for h, r in host_meta.items() if not r.get("ok")}
            if failures:
                print("Failures:")
                for h, r in failures.items():
                    print(f"  {h}: {r.get('error', 'unknown')}")
        if args.csv and dict_rows:
            _csv_write_dicts(args.csv, dict_rows, ["host", "pduid", "outlet", "setting", "value", "ok", "command", "message"], args.csv_header)
        if not args.json:
            emit_run_summary(g, f"Batch {args.batch_action} run summary", host_meta.values())
        logger.info("batch: action=%s hosts=%d rows=%d", args.batch_action, len(targets), len(dict_rows))
        return batch_rc
    if args.batch_action == "outletgroups":
        dict_rows = [r for r in rows_all if isinstance(r, dict)]
        dict_rows.sort(key=lambda r: (str(r.get("host", "")), str(r.get("group", "")), str(r.get("action", ""))))
        if getattr(args, "group_action", "") == "export" and getattr(args, "output", None):
            export_payload = {"version": 1, "action": "batch outletgroups export", "created_at": datetime.now().isoformat(timespec="seconds"), "hosts": [r.get("export_data") for r in dict_rows if isinstance(r.get("export_data"), dict)]}
            try:
                os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
                with open(args.output, "w", encoding="utf-8") as fh:
                    json.dump(export_payload, fh, indent=2, sort_keys=True)
                for row in dict_rows:
                    if row.get("ok"):
                        row["message"] = f"{row.get('message', '')}; wrote {args.output}"
            except Exception as exc:
                dict_rows.append({"ok": False, "host": "", "action": "export", "group": "", "new_group": "", "command": "write export", "output": "", "message": str(exc)})
        batch_rc = exit_code_for_results(host_meta.values())
        if args.json:
            payload = {"ok": batch_rc == EXIT_OK, "action": args.batch_action, "exit_code": batch_rc, "summary": summarize_results(host_meta.values()), "rows": dict_rows, "hosts": host_meta, "method": "cli"}
            if getattr(args, "group_action", "") == "export":
                payload["export"] = {"version": 1, "hosts": [r.get("export_data") for r in dict_rows if isinstance(r.get("export_data"), dict)]}
            emit_json(payload)
        else:
            _print_outletgroups_rows("Batch outletgroups", dict_rows)
            if getattr(args, "group_action", "") == "export" and getattr(args, "output", None):
                print(f"Outlet group export written: {args.output}")
            failures = {h: r for h, r in host_meta.items() if not r.get("ok")}
            if failures:
                print("Failures:")
                for h, r in failures.items():
                    print(f"  {h}: {r.get('error', 'unknown')}")
        if args.csv and dict_rows:
            _csv_write_dicts(args.csv, dict_rows, ["host", "action", "group", "new_group", "ok", "command", "message", "output"], args.csv_header)
        if not args.json:
            emit_run_summary(g, f"Batch {args.batch_action} run summary", host_meta.values())
        logger.info("batch: action=%s hosts=%d rows=%d", args.batch_action, len(targets), len(dict_rows))
        return batch_rc
    rows_all.sort(key=lambda r: (r[0], r[1]))
    if args.json:
        date_str, time_str = now_date_time()
        payload_rows = []
        for idx, row in enumerate(rows_all, start=1):
            host = row[0]
            d = _row_outlet(row[1:])
            payload_rows.append({"index": idx, "date": date_str, "time": time_str, "host": host, "outlet": d["outlet"], "name": d["name"], "breaker_name": d["breaker_name"], "power_control": d["power_control"], "on_delay": d["on_delay"], "off_delay": d["off_delay"], "current_a": d["current_a"], "power_w": d["power_w"], "power_factor": d["power_factor"], "state_on_startup": d["state_on_startup"], "reboot_duration_s": d["reboot_duration_s"], "action": args.batch_action})
        batch_rc = exit_code_for_results(host_meta.values())
        emit_json({"ok": batch_rc == EXIT_OK, "action": args.batch_action, "exit_code": batch_rc, "summary": summarize_results(host_meta.values()), "date": date_str, "time": time_str, "rows": payload_rows, "hosts": host_meta})
    else:
        if rows_all:
            print_batch_table(f"Batch {args.batch_action}", rows_all, isatty_color(not args.no_color), table_mode=args.table_mode, table_cols=args.table_cols, table_preset=getattr(args, 'table_preset', None))
        failures = {h: r for h, r in host_meta.items() if not r.get("ok")}
        if failures:
            print("Failures:")
            for h, r in failures.items():
                print(f"  {h}: {r.get('error', 'unknown')}")
        if not rows_all and not failures:
            print("No reliable outlet readback data was available for the requested hosts.")
    if not args.json:
        emit_run_summary(g, f"Batch {args.batch_action} run summary", host_meta.values())
    if args.csv and rows_all:
        _csv_write(args.csv, _csv_rows_from_batch(rows_all, action=args.batch_action), header_mode=args.csv_header)
    logger.info("batch: action=%s hosts=%d rows=%d", args.batch_action, len(targets), len(rows_all))
    return exit_code_for_results(host_meta.values())

# This is the front door: parse args, dispatch the action, then get out of the way.
def main() -> None:
    gparser = build_global_parser()
    gargs, rest = gparser.parse_known_args()
    debug_commands = bool(getattr(gargs, "debug_commands", False))
    debug_deep = bool(getattr(gargs, "debug_deep", False))
    configure_trace(
        verbose=getattr(gargs, "verbose", 0),
        debug_commands=debug_commands,
        debug_deep=debug_deep,
        cli_transcript=getattr(gargs, "cli_transcript", False),
        log_sensitive=getattr(gargs, "log_sensitive", False),
    )
    set_log_host_context(getattr(gargs, "host", None) or ("multi-host" if getattr(gargs, "action", None) in {"batch", "inventory", "health-check", "config", "session", "outlet-config", "outletgroups"} else "unknown"))
    setup_logger(getattr(gargs, "log_file", None), bool(debug_commands or debug_deep or getattr(gargs, "verbose", 0)), bool(getattr(gargs, "log_json", False)))
    log_cmdline()

    if gargs.config_help:
        print(CONFIG_HELP)
        sys.exit(0)
    if gargs.help and not gargs.action:
        print(_main_help_text(include_examples=getattr(gargs, "with_examples", False) or "--with-examples" in rest))
        sys.exit(0)
    if not gargs.action:
        print(_main_help_text(include_examples=getattr(gargs, "with_examples", False)))
        sys.exit(0)

    aparser = build_action_parser(gargs.action, raw_argv=rest, preferred_host=gargs.host)
    if gargs.help:
        _print_action_help(gargs.action, aparser, include_examples=getattr(gargs, "with_examples", False) or "--with-examples" in rest, preferred_host=gargs.host)
        sys.exit(0)
    aargs = aparser.parse_args(rest)

    if gargs.action == "help":
        sys.exit(run_help(aargs, gargs))
    if gargs.action == "examples":
        sys.exit(run_examples())
    g = Globals(
        config=gargs.config, host=gargs.host, user=gargs.user, password=gargs.password,
        insecure=combine_tls_flags(gargs.insecure, gargs.secure), secure=gargs.secure,
        http=combine_scheme_flags(gargs.http, gargs.https), https=gargs.https,
        pduid=gargs.pduid, low_bank_max=gargs.low_bank_max, timeout=gargs.timeout, connect_timeout=getattr(gargs, "connect_timeout", None), read_timeout=getattr(gargs, "read_timeout", None),
        retries=gargs.retries, backoff=gargs.backoff, parallel=gargs.parallel,
        log_file=gargs.log_file, debug=bool(debug_commands or debug_deep),
        snmp_community=getattr(gargs, "snmp_community", None), snmp_version=getattr(gargs, "snmp_version", None),
        snmp_timeout=getattr(gargs, "snmp_timeout", None), snmp_retries=getattr(gargs, "snmp_retries", None),
        no_snmp=getattr(gargs, "no_snmp", False),
        verbose=getattr(gargs, "verbose", 0), no_progress=getattr(gargs, "no_progress", False),
        progress_interval=getattr(gargs, "progress_interval", 0.0), debug_commands=debug_commands, debug_deep=debug_deep,
        cli_transcript=getattr(gargs, "cli_transcript", False), log_sensitive=getattr(gargs, "log_sensitive", False),
        summary_file=getattr(gargs, "summary_file", None), summary_append=getattr(gargs, "summary_append", False),
        csv_header=getattr(gargs, "csv_header", "auto"),
        keep_session=False if getattr(gargs, "cleanup_session", False) else True,
        fresh_session=getattr(gargs, "fresh_session", False),
        no_checkpoint=getattr(gargs, "no_checkpoint", False), checkpoint_keep=getattr(gargs, "checkpoint_keep", False),
        resume=getattr(gargs, "resume", False), resume_latest=getattr(gargs, "resume_latest", False),
        checkpoint_file=getattr(gargs, "checkpoint_file", None), checkpoint_dir=getattr(gargs, "checkpoint_dir", DEFAULT_CHECKPOINT_DIR),
        table_mode=getattr(aargs, 'table_mode', 'compact'), table_cols=getattr(aargs, 'table_cols', None),
        table_preset=getattr(aargs, 'table_preset', None), debug_module=DebugModule(bool(debug_commands or debug_deep)),
    )

    cfg = AppConfig(g.config)
    if g.parallel is None:
        g.parallel = cfg.defaults().parallel
    configure_table_nicknames(cfg)

    if g.summary_file and not g.summary_append:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(g.summary_file)), exist_ok=True)
            open(g.summary_file, "w", encoding="utf-8").close()
            g.summary_append = True
        except Exception as exc:
            print(f"Warning: failed to initialize summary file {g.summary_file}: {exc}", file=sys.stderr)

    dep_rc = _preflight_dependencies(gargs.action, aargs, g, cfg)
    if dep_rc:
        sys.exit(dep_rc)

    if _action_needs_auth_prompt(gargs.action, aargs):
        u, p = cfg.get_auth(g.user, g.password)
        if u and not p:
            try:
                p = getpass.getpass("Password: ")
                g.user, g.password = u, p
            except Exception:
                pass

    try:
        if gargs.action == "setup":
            rc = run_setup(gargs, aargs, cfg)
        elif gargs.action == "list":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_list(aargs, g, cfg)
        elif gargs.action == "on":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_on_off(aargs, g, cfg, PowerAction.ON)
        elif gargs.action == "off":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_on_off(aargs, g, cfg, PowerAction.OFF)
        elif gargs.action == "reboot":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_single_port(aargs, g, cfg, PowerAction.REBOOT)
        elif gargs.action == "on_delay":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_single_port(aargs, g, cfg, PowerAction.ON_DELAY)
        elif gargs.action == "off_delay":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_single_port(aargs, g, cfg, PowerAction.OFF_DELAY)
        elif gargs.action == "reboot_delay":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_single_port(aargs, g, cfg, PowerAction.REBOOT_DELAY)
        elif gargs.action == "multi":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_multi(aargs, g, cfg)
        elif gargs.action == "batch":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_batch(aargs, g, cfg)
        elif gargs.action == "session":
            rc = run_session(aargs, g, cfg)
        elif gargs.action == "restart":
            rc = run_restart(aargs, g, cfg)
        elif gargs.action == "poweronstate":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_poweronstate(aargs, g, cfg)
        elif gargs.action == "outlet-config":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_outlet_config(aargs, g, cfg)
        elif gargs.action == "outletgroups":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_outletgroups(aargs, g, cfg)
        elif gargs.action == "health-check":
            rc = run_health_check(aargs, g, cfg)
        elif gargs.action == "credential-test":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_credential_test(aargs, g, cfg)
        elif gargs.action == "join-report":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_join_report(aargs, g, cfg)
        elif gargs.action == "user":
            rc = run_user(aargs, g, cfg)
        elif gargs.action == "logs":
            rc = run_logs(aargs, g, cfg)
        elif gargs.action == "inventory":
            rc = run_inventory(aargs, g, cfg)
        elif gargs.action == "snmp-test":
            setattr(aargs, "csv_header", g.csv_header)
            rc = run_snmp_test(aargs, g, cfg)
        elif gargs.action == "config":
            rc = run_config(aargs, g, cfg)
        else:
            print(f"Unknown action: {gargs.action}")
            rc = EXIT_USAGE
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        rc = EXIT_INTERRUPTED
    except Exception as exc:
        logger.exception("fatal: %s", exc)
        err = classify_exception(exc, "main", action=gargs.action)
        print(f"Fatal error: {err.get('message') or err.get('error')}")
        rc = int(err.get("exit_code") or EXIT_INTERNAL)
    sys.exit(rc)


if __name__ == "__main__":
    main()
