# Network Incident Pack

[![CI](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml)
[![CodeQL](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml)
[Latest release: v4.0.0](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

Network incidents rarely arrive with an obvious cause. A service may be unreachable because of DNS, a firewall policy, a withdrawn route, a failed BGP adjacency or an issue on the host itself. Engineers often spend the first part of an incident collecting the same evidence across multiple systems before they can establish what changed.

I built **Network Incident Pack** to automate that first pass, compare network state against a known-good baseline and produce an evidence-backed incident handoff. It combines Python-based host diagnostics, Cisco IOS-XE collection over SSH, and optional NetBox and Azure enrichment. The goal is to reduce repetitive troubleshooting, narrow the investigation and give the next engineer enough context to act without repeating the same checks.

## What an investigation looks like

Consider a branch that loses a route advertised by an upstream router. Is the branch the source of the incident, or is it experiencing the effects of a failure elsewhere?

```mermaid
flowchart LR
    E["Edge · AS 65001"] <-->|eBGP| C["Core · AS 65002"]
    C <-->|eBGP| B["Branch · AS 65003"]
    P["Python collector"] -. "SSH" .-> E
    P -. "SSH" .-> C
    P -. "SSH" .-> B
    N["NetBox · documented topology"] -. "optional HTTPS" .-> P
    P --> R["Baseline comparison · JSON and Markdown"]
```

*Topology used for the Cisco Modeling Labs validation. The collector accesses the routers through a separate management network.*

The collector captures interface state, cumulative error counters, default-table IPv4 routes and BGP neighbors using read-only IOS-XE commands. It compares those observations with a baseline captured during independently confirmed normal operation.

In the lab, shutting down the edge–core BGP adjacency removed an advertised prefix from both core and branch. With documented NetBox links and the captured router evidence, the investigation identified the branch as potentially affected downstream through core. Withdrawing the prefix without shutting down BGP produced a different finding. If a device or its topology could not be verified, the investigation reduced coverage rather than inventing a cause.

[Example downstream investigation](examples/investigation/downstream.md) · [Example with incomplete collection](examples/investigation/partial.md) · [IOS-XE lab validation plan](docs/IOSXE_LAB.md)

## Validation and results

I tested the investigation workflow against three Catalyst 8000V routers running IOS-XE 17.15.01a in Cisco Modeling Labs. Faults were introduced and reversed manually; the tool collected and analyzed evidence without changing device configuration.

| Live scenario | Observed result | Investigation time |
| --- | --- | ---: |
| Healthy network | No findings | 1.54 s |
| BGP adjacency loss | Peer loss and affected prefixes detected | 1.53 s |
| Route withdrawal | Missing prefixes detected with BGP still established | 1.55 s |
| Administrative interface shutdown | Interface state change detected | 1.64 s |
| Management connectivity loss | Partial collection; remaining evidence preserved | 5.80 s |
| Restricted command | Missing route evidence reported without claiming a route outage | 1.52 s |

These times measure the investigation command through report generation after the test condition was established. They are not outage detection or recovery SLAs. The final restored network produced zero findings in 1.52 seconds.

A separate test used the real NetBox 4.2.9 HTTPS API with recorded IOS-XE captures. It verified three device identities, 13 interfaces, eight IP assignments and two reciprocal links. Downstream attribution reached medium confidence for peer loss and prefix withdrawal; a missing inventory ID correctly suppressed that attribution.

**Evidence:** [Sanitized screenshots, snapshots, reports and timings](https://github.com/JNHolman/network-incident-pack/releases/download/v4.0.0/network-incident-pack-v4.0.0-evidence.zip) · [Full validation scope](docs/RELEASE-4.0.0.md#validation)

### Host and cloud diagnostics

Not every incident requires access to a router. The host diagnostic workflow checks DNS, ICMP, traceroute, TCP services, interfaces, routes, neighbors and sockets. It distinguishes reachability, service health and collection quality instead of allowing a single failed probe to determine the outcome.

![Live host-side diagnostic demo showing a refused service](assets/network-incident-pack-demo.gif)

The local demo uses real sockets and DNS conditions. A refused TCP connection degrades service health but still proves the remote side answered.

I also tested the tool from an external macOS client against a deployed Azure Ubuntu VM. The incident run classified service health as **DEGRADED** and reachability as **HEALTHY**, while retrieving VM, NIC, VNet, subnet and NSG metadata through Azure Resource Manager.

| Azure test | Observation |
| --- | --- |
| TCP/8080 | Connection succeeded |
| TCP/8443 | Timed out with an NSG rule blocking traffic |
| ICMP and traceroute | Ping failed; traceroute did not reach the VM |
| TCP/8081 (separate test) | No listener; external timeout despite a TCP reset observed in the guest capture |

The successful TCP connection was stronger evidence of reachability than the failed ping. Cloud configuration supplied context, not a substitute for testing the actual path.

[Azure live validation](examples/azure_validation.md) · [Host incident report](examples/sample_output.md)

## Architecture and engineering decisions

The CLI is a thin entry point over reusable Python application services. Collectors, parsers, analysis, integrations and report writers can be tested independently.

| Stage | Host diagnostics | Multi-device investigation |
| --- | --- | --- |
| Scope | Direct target or YAML/JSON inventory; optional NetBox lookup | Explicit inventory and operator-selected baseline |
| Collect | Local commands and network probes; optional IOS-XE SSH | One read-only SSH session per selected router |
| Normalize | Structured results alongside original host command output | Timestamped interfaces, routes, BGP and per-command coverage; raw device transcripts discarded |
| Analyze | Deterministic health and reachability rules | Observed state changes, possible causes, evidence references and qualitative confidence |
| Enrich | Optional read-only Azure ARM and NetBox APIs | Optional read-only NetBox topology |
| Deliver | Validated JSON and Markdown; opt-in ServiceNow work notes | Private snapshots and JSON/Markdown investigation reports; offline replay |

Several design choices matter during an incident:

- **Evidence before attribution.** Missing collection is not an outage. An empty successfully parsed route table is valid, but an incomplete one is not. Baseline changes in BGP uptime or multipath ordering alone do not create findings. Counter resets are distinguished from increases, and cumulative errors alone do not prove a fault.
- **Topology is documented intent, not discovery.** Correlation requires matching device identities, reciprocal links and supported routing evidence. Stale or partial evidence lowers confidence; retained alternate paths prevent a missing-prefix finding. NetBox cannot expand the authorized SSH target list.
- **Bounded collection.** Concurrent I/O speeds up independent checks, with capped workers, command timeouts and collection budgets. A device or command failure leaves other completed observations available. Timeouts bound operations but are not a hard termination guarantee for every driver call.
- **Read-only by default.** SSH verifies known host keys and restricts commands. Credentials come from the environment, and reports are sanitized and validated. Only explicit host-side ServiceNow updates write externally; uncertain delivery is reported without an automatic write retry that could duplicate a work note. Investigation commands do not perform remediation or update tickets.
- **Reproducible results.** Versioned evidence contracts, deterministic finding order and offline comparison make a diagnosis reviewable without reconnecting to the network. Concurrent report writers reserve distinct filenames.

See [Engineering and Architecture](docs/ENGINEERING.md) and [Investigation evidence and interpretation](docs/INVESTIGATION.md#evidence-and-limitations) for the implementation details.

## Try it locally

Python 3.10 or later is required.

```bash
python -m pip install -e .
incident-pack investigate --mock --mock-scenario downstream
```

This runs a synthetic multi-device incident through the same comparison and reporting logic without SSH, NetBox or credentials. Exit code 3 is expected: actionable changes were detected.

To replay a saved investigation or exercise real local socket diagnostics:

```bash
incident-pack compare --baseline examples/investigation/baseline.json \
  --current examples/investigation/incident.json

python -m lab.live_demo --scenario service-refused --out-dir ./lab-output
```

For authorized IOS-XE devices, install the Cisco extra:

```bash
python -m pip install -e ".[cisco]"
```

Follow the [inventory and baseline guide](docs/INVESTIGATION.md#authorized-capture) and [SSH credential and host-key requirements](SECURITY.md#cisco-ios-xe) before collecting a live snapshot. Single-target diagnostics also support explicit `--iosxe` activation. Host-only operation does not require Netmiko.

## CI/CD and release verification

GitHub Actions runs the test matrix across Python 3.10–3.12 with and without Netmiko. The v4.0.0 release passed 282 tests in each Cisco-enabled configuration and 277 tests with five expected driver-dependent skips in each base configuration. Ruff, wheel installation, archive verification, CodeQL and Dependency Review also passed. All nine hosted checks on the merged release tree passed.

[Hosted CI](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml) · [Release artifacts and checksums](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

## Scope and limitations

The network is observed, not automatically repaired. Route and adjacency changes do not prove an application outage, and inferred causes require independent verification.

Live IOS-XE and the real NetBox API were validated separately, not with simultaneous fresh collection. CML interrupted forwarding during the carrier-loss test but left interface state up. Physical carrier loss and reproducible error-counter increases remain unverified in a live environment; the corresponding synthetic tests are labeled separately. The restricted command was hidden by IOS-XE rather than rejected through explicit AAA denial. Windows parsing uses fixtures, and ServiceNow integration uses simulated HTTP contracts.

## Documentation

- [Investigation guide](docs/INVESTIGATION.md)
- [Engineering and architecture](docs/ENGINEERING.md)
- [Validation](docs/VALIDATION.md) and [IOS-XE lab validation plan](docs/IOSXE_LAB.md)
- [Security](SECURITY.md)
- [Release notes](docs/RELEASE-4.0.0.md)
- [License](LICENSE)
