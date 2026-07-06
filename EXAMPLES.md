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
encli.py --snmp-community COMMUNITY --parallel 20 inventory --host-file hosts.txt \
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
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config dns \
  --hostname pdu-a01 --domain-name example.net --primary-dns 192.0.2.53 --secondary-dns 192.0.2.54
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config web --https-enable true --http-enable false --redfish-enable true
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config redfish --enabled true
encli.py --user USER --password PASSWORD --insecure --host 192.0.2.10 config ntp --enabled true --server 192.0.2.53 --server2 192.0.2.54
encli.py --user USER --password PASSWORD --insecure config dns \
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
