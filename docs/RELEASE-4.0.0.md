# Network Incident Pack 4.0.0

Compare a known-good snapshot with an incident capture across multiple Cisco IOS-XE devices. Each finding identifies the observed change. Probable causes and potential downstream impact appear separately with confidence levels and evidence references.

## Start here

Python 3.10 or later is required. From the extracted source directory, run the following offline example.

```bash
python -m pip install .
incident-pack investigate --mock --mock-scenario downstream
```

Exit 3 is expected for this example. Exit 0 means a complete investigation found no actionable change, 1 signals incomplete coverage or an operational failure, and 2 indicates invalid input. Review coverage even when the report contains findings.

For authorized live collection, install `python -m pip install ".[cisco]"`, verify [SSH host keys and credential handling](../SECURITY.md#cisco-ios-xe), and follow the [inventory and baseline guide](INVESTIGATION.md). Existing host diagnostics work without Netmiko. Host reports retain schema v2. Snapshots and investigations use separate v1 schemas.

## What changed

- `snapshot` records UTC capture windows, per-command coverage, interface state and counters, IPv4 routes and BGP neighbors. Concurrency is bounded. A device failure leaves the remaining results available.
- `investigate` compares the current state with an operator-selected baseline. `compare` replays saved snapshots offline. Neither command performs remediation or posts incident findings to ServiceNow.
- Optional read-only NetBox topology checks explicit device IDs and direct interface peers. Inventory never expands the SSH target list. Incomplete topology prevents cross-device attribution.
- ServiceNow work-note writes are never retried automatically. Check the ticket before resubmitting a write whose delivery is uncertain. Read retries remain enabled. Concurrent report writers reserve distinct output names.

## Validation

The [sanitized evidence bundle](https://github.com/JNHolman/network-incident-pack/releases/download/v4.0.0/network-incident-pack-v4.0.0-evidence.zip) separates two experiments.

| Experiment | Result |
| --- | --- |
| Live CML, three Catalyst 8000V routers running IOS-XE 17.15.01a | Healthy controls, peer shutdown, prefix withdrawal, administrative shutdown, management loss and command restriction behaved as expected. The final control had three complete devices and zero findings. |
| Live NetBox 4.2.9 API with recorded CML device evidence | Three device IDs, 13 interfaces, eight address assignments and two reciprocal links matched. Both peer loss and prefix withdrawal implicated the branch path through core at medium confidence. An absent branch ID reduced coverage and suppressed downstream attribution. |

## Limits of the evidence

- The two experiments ran separately. Simultaneous fresh SSH and NetBox collection remains unverified. The mismatch test used a nonexistent ID. Operators must also check that valid IDs belong to the intended devices.
- Stopping the virtual edge–core link interrupted forwarding while both interfaces stayed up. The first comparison showed no change. BGP loss became visible after hold expiry. True carrier loss and shared-link attribution still need live validation.
- The lab could not generate repeatable error-counter increases. Counter growth and physical link-down examples use synthetic evidence.
- IOS hid the restricted route command. Explicit AAA denial was not exercised. Routing changes alone do not prove an application outage.
