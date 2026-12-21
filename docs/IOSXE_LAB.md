# Cisco IOS-XE lab validation plan

**Status — planned, no live IOS-XE validation recorded.** The automated suite uses synthetic command output, a simulated SSH channel and mocked integrations. It can verify the collector and report contracts without a router. Device compatibility requires a separately authorized lab run.

## Offline preflight

Use two clean Python environments. Install the project with `python -m pip install -e .` in one and `python -m pip install -e ".[cisco]"` in the other. Run the following from the repository root in each environment.

```bash
python -m pip check
python -m unittest discover -s tests -p 'test_iosxe*.py' -v
incident-pack --target 192.0.2.10 --mock --iosxe --non-interactive --out-dir ./lab-output/mock
```

- The base environment must have no Netmiko. Only driver-dependent tests should skip. The Cisco environment must run those tests, including the simulated device read timeout.
- In both environments, expect exit 0, schema v2 JSON and matching Markdown. Verify `device_evidence.status` is `skipped` with `error_type` set to `mock_mode`. The mock path must not look up SSH credentials or initiate an SSH session.
- Keep ServiceNow, NetBox and Azure disconnected. The mocked ticket test checks that device command output, identifiers and injected private markers stay out of work notes. Host command text is still part of normal notes.

## Future isolated lab

Use a disposable, isolated IOS-XE environment such as Cisco Modeling Labs. Connect the collector only to the management network of two lab routers. Use a separate data link for a preconfigured eBGP session. Keep production routes and external ticketing systems out of the lab.

1. Record the approved targets, test window, Git revision, IOS-XE images, Python and Netmiko versions. Save the baseline lab snapshot and have the lab owner verify the expected state independently from the console.
2. Prepare a read-only account under the [SSH policy](../SECURITY.md#cisco-ios-xe). Verify host keys out of band. Use a dedicated known_hosts file and exactly one authentication method. Keep secrets, key files and private reports outside the repository.
3. Have the lab owner prepare the scenarios below as separate snapshots. The collector must never create faults, clear counters or change device configuration.
4. For each authorized snapshot, run host diagnostics first without `--iosxe`, then add `--iosxe` with the same resolved target and host options. Use `--non-interactive` and a fresh restricted output directory per run. Record the exit code before any other command. Compare one worker with the normal worker limit.
5. Check the device's session or AAA records. Allow prompt synchronization, `terminal width 511`, `terminal length 0` and the three commands below. Stop on an unexpected command, privilege escalation, repeated login attempt or an unapproved destination.

### Independent reference checks

| Read-only observation | Compare with local JSON under `device_evidence` |
| --- | --- |
| `show interfaces` | Match names, admin state, link and protocol state. Compare input, output, CRC and drop counters. Missing counters remain null. Record capture times because counters may move. |
| `show ip route` | Compare default IPv4 table prefixes and next hops. Count equal-cost paths separately. Verify connected routes, inherited masks and whether a default route exists. |
| `show ip bgp summary` | Match peer, remote AS, uptime, state and prefixes. A numeric zero is an established peer with zero received prefixes. |

### Acceptance matrix

| Condition | Expected evidence and outcome |
| --- | --- |
| Baseline, established peers and a default route | All device sections succeed, exit 0. Host health and host command counts remain independent of device observations. |
| Admin-disabled interface, missing default or idle peer | Each observation matches the console. Successful collection still returns 0. No invented reachability failure. |
| Empty route table or unconfigured BGP | A genuinely empty table returns an empty list. Explicitly inactive BGP returns `not_configured`. Neither alone makes collection partial. |
| One show command denied | Remaining permitted commands complete. The denied section reports `authorization_denied`, overall status is `partial`, exit 1. |
| SSH channel lost during routing output | Earlier interfaces remain available. Routes fail, BGP is skipped, exit 1. Verify session closure and no retry. |
| Untrusted key or rejected authentication | One failed session, no show commands, no retry, host reports preserved, exit 1. Use a disposable trust file and lab credentials only. |
| Concurrent runs on one collector host | Distinct matching JSON and Markdown pairs, no overwritten evidence and no active sessions or temporary reservations after normal completion. |

Use offline fixtures for malformed and truncated tables, timeouts and CRC errors that the simulator cannot reproduce. Do not count a fixture result as a device observation. The SSH budget bounds scheduling and reads, without guaranteeing a hard wall-clock cutoff for every driver operation.

## Review and cleanup

For each case record the snapshot, expected state, observed status and exit code, elapsed time, evidence references, and a verdict of pass, fail or untested. Compare JSON and Markdown against the same capture. Verify summaries contain counts and fixed diagnostic codes only for the device section. Never attach unsanitized topology, command transcripts, key material or credentials to a ticket or pull request.

A passing lab run requires agreement with independent observations, no unexpected commands or configuration differences, no leaked secrets and no orphaned SSH sessions. Document any image-specific gaps before claiming compatibility. Restore snapshots, revoke temporary access and remove disposable trust files and reports according to the lab's retention policy.

## Additional 4.0 validation after lab authorization

1. Use two approved routers with verified keys, known interface names and an independently verified direct NetBox link. Keep all other inventory entries outside the selection.
2. Follow the [investigation guide](INVESTIGATION.md). Record a healthy baseline, then compare worker limits 1 and 2. Verify per-device timestamps, distinct sessions, coverage and command logs.
3. Have the lab owner provide isolated snapshots for BGP loss, a removed route, a failed interface and increasing errors. Verify each confirmed change against the console. Use a third downstream router or the offline downstream fixture for propagation and alternate-path checks.
4. Deny one command and separately make one router unavailable. Expect exit 1, preserved successful sections and no fabricated missing routes. Repeat without NetBox, with a stale mapping and with untrusted host keys.
5. Replay the saved captures offline and compare findings, confidence and evidence references. Check permissions, confirm the baseline is unchanged and follow the cleanup procedure above. Record image and API compatibility separately from fixture results.
