# Enlogic PDU CLI

A scriptable command-line tool for Enlogic PDU outlet control, inventory, session cleanup,
configuration, logs, users, credential checks, and SNMP-assisted reporting.

The command surface is intentionally current-only. Removed top-level commands are not kept as aliases.
If help says a command exists, that is the supported command to use.

## Command pattern

```bash
encli.py [GLOBALS] ACTION [ACTION OPTIONS]
```

Examples:

```bash
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 list
encli.py --parallel 20 inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
encli.py --snmp-community COMMUNITY snmp-test --host-file hosts.txt --csv /tmp/snmp_test.csv
```

## Current actions

```text
  help               Show the man-page-style overview or help for one action.
  setup              Create/update the INI config file; use setup hosts to list configured nicknames/groups.
  examples           Print practical copy/paste examples without bloating normal --help.
  list               List all outlets, or one outlet with --port/--outlet/--label.
  on                 Turn one, several, or all outlets on; falls back to SSH CLI if web/API control fails.
  off                Turn one, several, or all outlets off; falls back to SSH CLI if web/API control fails.
  reboot             Reboot/cycle one outlet; falls back to SSH CLI if web/API control fails.
  on_delay           Run the outlet on-delay action for one outlet; falls back to SSH CLI if needed.
  off_delay          Run the outlet off-delay action for one outlet; falls back to SSH CLI if needed.
  reboot_delay       Run the outlet reboot-delay action for one outlet; falls back to SSH CLI if needed.
  poweronstate       List or set outlet startup power state over SSH CLI: on, off, or lastknown.
  outlet-config      Set outlet name, startup state, and delay values over SSH CLI.
  outletgroups       List, create, edit, rename, export/import, delete, and control outlet groups over SSH CLI.
  multi              Run one outlet-control action against multiple ports on one PDU.
  batch              Run list/control/poweronstate/outlet-config/outletgroups actions across multiple PDUs.
  session            Inspect and manage Redfish/session-service state.
  restart            Reboot/restart the PDU manager by Redfish, SSH CLI, or auto fallback.
  health-check       Check login, inventory, Redfish, and optional CLI outlet consistency.
  inventory          Show firmware, serial, model, outlet counts, users, and fleet summary; supports --snmp-only.
  snmp-test          Test SNMP reachability/community and show a small inventory probe summary.
  config             Configure network, DNS, web/Redfish, NTP, syslog, link, time, and DST settings.
  credential-test    Test multiple username/password combinations against one or many PDUs.
  join-report        Join inventory and credential-test CSV reports into one host-keyed table/CSV/JSON report.
  user               Manage users, roles, sessions, and password policy through SSH CLI.
  logs               Fetch, review, summarize, and catalog PDU logs.
```

For action-specific flags:

```bash
encli.py ACTION --help
encli.py ACTION --help --with-examples
encli.py help ACTION --with-examples
```

## Global behavior

- Put global options before the action.
- Use `--parallel N` for multi-host work.
- Use `--no-progress` for quiet runs or `--progress-interval SEC` to throttle progress.
- Use `--summary-file PATH` for plain-text summaries.
- Use `--log-file PATH` with `--debug-commands` or `--debug-deep` for diagnostics.
- Use `--config-help` to print the annotated INI template.

## Setup and config

Create or update the INI file:

```bash
encli.py --config ~/.enlogic.ini setup
```

List configured host nicknames and groups:

```bash
encli.py setup hosts
```

Print the annotated config template:

```bash
encli.py --config-help
```

The generated INI includes these sections:

```ini
[auth]
user = USER
password = PASSWORD

[defaults]
http = false
insecure = false
pduid = 1
low_bank_max = 24
timeout = 10.0
connect_timeout = 3.0
read_timeout = 10.0
retries = 3
backoff = 0.5
parallel = 10

[hosts]
SITEA.ROOM01.PDU001 = 198.51.100.11

[host_groups]
room01 = SITEA.ROOM01.*

[snmp]
enabled = true
fallback = true
community = COMMUNITY
version = 2c
timeout = 1.0
retries = 0
```

## Dependencies

The script performs dependency preflight checks before commands that need external tools.

SNMP paths require Net-SNMP tools:

```bash
sudo apt install snmp
```

SSH CLI-backed paths require OpenSSH and `python3-pexpect`:

```bash
sudo apt install openssh-client python3-pexpect
```

Required dependency failures stop before a long fleet run starts. Optional fallback gaps warn up front
instead of waiting until after a long-running command has started.

## Host selectors and groups

Host inputs can be raw IPs, configured nicknames, wildcard selectors, or `@group` names.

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

Nicknames are resolved in both directions. If the host file contains an IP that exists in `[hosts]`, output tables and CSV rows can still include the nickname.

## Progress and long-running commands

Progress is shown for work that can take a moment, including inventory, credential tests, health checks, batch work, and restart wait checks.

```bash
encli.py --progress-interval 5 --parallel 20 inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
encli.py --no-progress credential-test --host-file hosts.txt --credential-file creds.txt --json
```

Restart wait checks require both web and SSH service readiness by default:

```bash
encli.py --user USER --password PASSWORD --host 192.0.2.10 restart --method cli --wait-online
encli.py --user USER --password PASSWORD --host 192.0.2.10 restart --method auto --wait-online --wait-mode services
```

## Session reuse

Session-capable Redfish and web/API paths cache the session cookie per base URL and username at:

```text
~/.cache/enlogic_cli/session_cache.json
```

The default behavior is to reuse the cached session. The cache file is written with
owner-only permissions when possible. Use `--fresh-session` to force a new login,
or `--cleanup-session` to delete the session used by the command before exit.

Use the cache helper when you need to inspect or clear local cached sessions without
touching the remote PDU:

```bash
encli.py session cache show
encli.py -H 192.0.2.10 session cache clear
encli.py session cache clear --all
```

Cache tables identify entries as `nickname (IP)` when a matching nickname is configured,
and as just the host/IP when no nickname is known. Raw session tokens are not printed.

## SNMP support

SNMP can be used for quick reachability testing, SNMP-only inventory sweeps, and inventory fallback fields.

```bash
encli.py --snmp-community COMMUNITY snmp-test --host-file hosts.txt --csv /tmp/snmp_test.csv
encli.py --snmp-community COMMUNITY inventory --host-file hosts.txt --snmp-only --csv /tmp/snmp_inventory.csv
encli.py --snmp-community COMMUNITY inventory --host-file hosts.txt --snmp-only --csv /tmp/snmp_inventory.csv --snmp-outlets-csv /tmp/snmp_outlets.csv
encli.py --snmp-community COMMUNITY inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv
```

SNMP fallback fills missing inventory fields when configured. It does not overwrite data already gathered from better sources.

## Output files

Common output patterns:

```bash
encli.py inventory --host-file hosts.txt --csv /tmp/pdu_inventory.csv --csv-only
encli.py credential-test --host-file hosts.txt --credential-file creds.txt --csv /tmp/pdu_credential_test.csv
encli.py join-report --inventory-csv /tmp/pdu_inventory.csv --credential-csv /tmp/pdu_credential_test.csv --csv /tmp/pdu_combined_report.csv
encli.py --summary-file /tmp/pdu-run-summary.txt health-check --host-file hosts.txt
```

Human tables with a `Host` column include `Nickname` next to it. Hosts without a configured nickname show `no nick`.

## Examples

Longer copy/paste examples are in `EXAMPLES.md` and are also available from the CLI:

```bash
encli.py examples
```

## Documentation maintenance

`tools/check_docs.py` validates that README and examples track the current command parser,
that removed top-level commands have not crept back into docs, and that example commands
still parse.

```bash
python3 tools/check_docs.py
```
