# Multi-device investigations

## Offline demonstration

Install the base package with `python -m pip install -e .`. The demonstration generates synthetic evidence and runs the same snapshot validation, comparison, detection and reporting used for live captures. It never loads SSH or NetBox credentials.

```bash
incident-pack investigate --mock --mock-scenario downstream
incident-pack compare --baseline examples/investigation/baseline.json \
  --current examples/investigation/incident.json
```

Both examples return 3. Inspect the [downstream report](../examples/investigation/downstream.md) and [partial capture report](../examples/investigation/partial.md). Other scenarios are `healthy`, `bgp-loss`, `missing-route`, `interface-down`, `errors`, `counter-reset`, `netbox-unavailable`, `partial` and `independent`.

## Authorized capture

Install the Cisco extra and follow the [SSH and artifact policy](../SECURITY.md). Provide a version 1 inventory. Only names selected in `snapshot.devices` are contacted. Use unique inventory names composed of letters, digits, dot, underscore, colon or hyphen. The following addresses are reserved for documentation.

```yaml
version: 1
snapshot:
  devices: [edge, core]
devices:
  edge:
    address: 192.0.2.1
    netbox_id: 101
  core:
    address: 192.0.2.2
    netbox_id: 102
```

Check the selection first with `incident-pack snapshot --config inventory.yaml --mock`. Inventory mock runs record skipped observations. Keep mock, synthetic and live captures separate.

Collect a baseline during independently confirmed normal operation. Review its coverage, retain the printed filename and explicitly select that file for each investigation.

```bash
incident-pack snapshot --config inventory.yaml --netbox-topology --out-dir ./baselines
incident-pack investigate --config inventory.yaml --netbox-topology \
  --baseline "$BASELINE" --workers 4 --out-dir ./incidents
```

The second command captures current evidence, saves it, compares it with the selected baseline and writes private JSON and Markdown reports. Omit `--netbox-topology` to collect without inventory enrichment. Use `compare` with two saved snapshots for offline replay. No command promotes a capture to baseline automatically.

Workers follow the CLI override, then `defaults.max_workers`, then 4, with a maximum of 16. Set `--workers 1` for serial collection. Each device has one SSH session and three sequential read-only commands. The existing per-command timeout and device budget default to 15 and 60 seconds. They limit reads and scheduling without guaranteeing a hard deadline for every driver operation.

| Exit | Interpretation |
| --- | --- |
| 0 | Complete with no actionable change, or successful inventory mock |
| 1 | Partial or failed collection, insufficient coverage, failed enrichment or artifact I/O failure |
| 2 | Invalid inputs or incompatible snapshots |
| 3 | Complete analysis with actionable changes |

Operational failures take precedence over findings. Inspect saved evidence even after a nonzero exit. A publication error can leave an earlier complete artifact. Existing host diagnostics retain their own exit codes and schema v2.

## Evidence and limitations

Snapshot schema v1 records capture and per-device UTC windows, identity, coverage, normalized device results and separately timestamped topology. Investigation schema v1 records both capture IDs, evidence references, previous and current values, severity, hypotheses and limitations. Markdown limits the number of findings shown. JSON retains all observations.

- Compare only the same inventory name, address and optional NetBox ID. Missing or changed identities and failed sections reduce coverage. An empty successfully parsed table is valid. Multipath ordering and advancing BGP uptime do not create findings.
- Decreasing counters suggest a reset or wrap. Suppress increases on that interface for that interval. Cumulative increases alone cannot prove the cause of an outage.
- Review the full collection window. Captures spanning over five minutes or separated by over 24 hours lower confidence. Capture order cannot prove event order. Overlapping or reversed distinct runs are rejected.
- Paired interface failures require an unchanged documented link. BGP evidence uses the prior connected network and matching BGP next hops. Potential downstream impact requires both devices to lose the same prefix and every prior path to use the same documented neighbor, which owned the next hop. Retained alternate paths prevent a missing-prefix finding. No application connectivity is tested.
- Confidence is qualitative. Partial or stale evidence limits attribution. Verify assumptions against independent observations before drawing operational conclusions.

## Optional inventory contract

Use `NETBOX_URL` and a restricted `NETBOX_TOKEN`. The client supports the NetBox 4.2 DCIM list API, [tested with 4.2.9 and recorded IOS-XE evidence](RELEASE-4.0.0.md#validation). Match `devices/?id=` by numeric ID and read `interfaces/?device_id=` using count, next and results. Each direct link requires one `dcim.interface` peer with a nested device ID, interface ID and name. The client bounds reads to 100 pages of up to 100 interfaces per device, rejects scope changes and ignores peer addresses for SSH.

Topology is documented intent. Verify that IDs and exact interface names are current before capture. There is no discovery, path tracing through patch panels or inference of new targets. Only complete topology can support cross-device link attribution. A complete empty link set is distinct from disabled, skipped, unavailable, unmatched and partial coverage. Existing ServiceNow, Azure and host-side workflows are separate from these commands.
