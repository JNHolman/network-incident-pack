# Network Incident Pack

[![CI](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml)
[![CodeQL](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml)
[Release v4.0.0](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

When a network outage disrupts a branch office or business service, engineers must quickly determine what failed, where the problem started and which other systems may be affected. Gathering that evidence manually across devices and cloud services takes time and can delay the response.

I built **Network Incident Pack**, a Python-based incident automation tool that collects troubleshooting evidence, compares it with a known-good network state and generates a report showing what changed, the likely cause and what still needs investigation. It gives operations teams a consistent starting point for troubleshooting and escalation.

In a controlled three-router Cisco lab, the tool analyzed routing and interface failures in under two seconds per investigation after the faults were established. All 18 live investigations reproduced identical reports through offline replay. These results demonstrate repeatable diagnosis, not a measured reduction in production outage duration.

## Investigating a routing failure

![Three Catalyst 8000V routers and an Ubuntu collector in Cisco Modeling Labs](assets/cml-topology.jpg)

*Live CML lab: edge (AS 65001), core (AS 65002) and branch (AS 65003), with a separate management network for SSH collection.*

The lab used three Catalyst 8000V routers running IOS-XE 17.15.01a. Edge advertised 203.0.113.0/24 through core to branch. I captured a healthy baseline, shut down the edge–core BGP adjacency, and ran an investigation without changing anything through the tool itself.

![Actual CLI output from the BGP adjacency-loss investigation](assets/cml-bgp-investigation.jpg)

The investigation finished in **1.530 seconds**, collected all three devices and returned five observations:

- The edge–core BGP session was lost on both sides.
- Core and branch lost the same advertised prefix.
- Branch remained established with core but received zero prefixes.

It reported the BGP neighbor loss as a possible cause at low confidence, rather than automatically blaming core or branch. With no documented topology available during that run, it did not assert a downstream dependency.

In a separate experiment, I provisioned NetBox 4.2.9 and replayed the captured router evidence against its real HTTPS API. With verified device and link mappings, the same incident supported this additional finding:

> branch may have lost reachability to 203.0.113.0/24 via core (medium confidence, F0003, F0001)

Removing the branch inventory ID suppressed that attribution. This demonstrated why inventory quality matters when automating incident correlation. The two experiments were separate; simultaneous fresh SSH and NetBox collection has not been validated.

## Measured results

| Live IOS-XE scenario | Result | CLI time |
| --- | --- | ---: |
| Healthy baseline | Zero findings | 1.542 s |
| BGP adjacency loss | Five observations | 1.530 s |
| Prefix withdrawal | Missing routes; BGP remained established | 1.552 s |
| Administrative interface shutdown | Interface and routing changes | 1.644 s |
| Management connectivity loss | Partial collection; other devices preserved | 5.802 s |
| Restricted route command | Missing evidence reported | 1.516 s |

| Additional validation | Result |
| --- | --- |
| Parallel vs. serial healthy comparison | 1.542 s vs. 2.674 s (42% shorter in these two runs) |
| Offline replay of live investigations | 18/18 reproduced identical reports and exit codes |
| NetBox inventory validation | 3 devices, 13 interfaces, 8 IP assignments, 2 reciprocal links |
| Final restored network | 3/3 devices complete, zero findings in 1.519 s |

Times measure command execution and report generation after the fault was established, not outage detection or recovery time. The serial comparison is a lab observation, not a performance benchmark or production MTTR claim.

[Sanitized validation evidence, screenshots and reports](https://github.com/JNHolman/network-incident-pack/releases/download/v4.0.0/network-incident-pack-v4.0.0-evidence.zip) · [Full validation results](docs/RELEASE-4.0.0.md#validation)

## How it works

The Python CLI supports two complementary workflows:

| | Host diagnostics | Multi-device investigation |
| --- | --- | --- |
| Collect | DNS, ICMP, traceroute, TCP, routes, interfaces, neighbors and sockets | IOS-XE interfaces, IPv4 routes, BGP neighbors |
| Analyze | Reachability, service health and collection quality | Baseline changes, possible causes and downstream impact |
| Enrich | Optional NetBox lookup and Azure ARM context | Optional NetBox topology |
| Deliver | JSON, Markdown and opt-in ServiceNow work notes | Snapshots, findings, confidence and evidence references |

```mermaid
flowchart LR
    A["Host probes and IOS-XE SSH"] --> B["Normalize and validate evidence"]
    B --> H["Host health rules"]
    B --> D["Compare network snapshots"]
    N["NetBox inventory"] -. "optional topology" .-> D
    Z["Azure ARM"] -. "optional context" .-> H
    H --> R["JSON / Markdown"]
    D --> R
    H -. "explicit opt-in" .-> S["ServiceNow"]
```

### Engineering decisions

- **Baseline comparison:** Compare the same device identities, preserve multipath information and distinguish missing evidence from a successfully parsed empty table. Counter resets do not become false error increases.
- **Evidence correlation:** Infer potential downstream impact only when matching prefixes, previous next hops and documented links support the relationship. Stale or incomplete evidence limits confidence.
- **Bounded concurrency:** Cap workers, per-command timeouts and retries. A failed device does not discard completed observations. Host-only collection remains available without Netmiko.
- **Safe execution:** Verify SSH host keys, allowlist read-only commands and restrict collection to explicitly selected devices. Keep raw host output for escalation but discard raw device transcripts.
- **Reliable handoff:** Redact recognizable credentials, validate reports before external delivery and reserve unique output filenames. ServiceNow writes are opt-in and never automatically retried when delivery is uncertain.

The CLI uses reusable Python services with separate collectors, parsers, analysis, integrations and report writers. [Engineering and architecture](docs/ENGINEERING.md) · [Investigation contracts and correlation rules](docs/INVESTIGATION.md)

## Host and cloud validation

The host workflow separates a failed service from a failed network path. In this live localhost demonstration, a TCP connection refusal degrades service health but confirms a Layer 4 response.

![Live host diagnostic demonstration](assets/network-incident-pack-demo.gif)

I also deployed an Azure Ubuntu VM and tested it from an external macOS client.

| Condition | Evidence |
| --- | --- |
| TCP/8080 allowed and listening | Successful connection |
| TCP/8443 blocked by NSG | Timeout; no packets reached the guest |
| TCP/8081 allowed, no listener (separate test) | External timeout; guest capture showed TCP reset |
| ICMP and traceroute | Ping failed; traceroute did not reach the VM |

The ARM-enriched incident run tested 8080 and 8443 and returned **DEGRADED** health with **HEALTHY** reachability. Azure VM, NIC, VNet, subnet and NSG metadata added context, while the successful TCP connection established reachability.

[Azure live evidence](examples/azure_validation.md) · [Sample host report](examples/sample_output.md)

## Continuous integration and release verification

GitHub Actions runs six dependency configurations across Python 3.10–3.12, with and without Netmiko, on pull requests and main-branch pushes.

- **Regression:** 282 tests per Cisco-enabled job; 277 passed and five expected skips per base job.
- **Execution:** Installed CLI checks, mock isolation and real loopback validation.
- **Quality and security:** Ruff, CodeQL and pull-request Dependency Review.
- **Release integrity:** Build archives from the tracked Git tree and verify them before release. The published v4.0.0 artifacts were manually released after verification.

All nine hosted checks on the merged release tree passed.

[GitHub Actions](https://github.com/JNHolman/network-incident-pack/actions) · [Release artifacts and checksums](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

## Run it yourself

Requires Python 3.10+. These commands run without device access or integration credentials:

```bash
python -m pip install -e .
incident-pack investigate --mock --mock-scenario downstream
incident-pack compare --baseline examples/investigation/baseline.json \
  --current examples/investigation/incident.json
```

Exit code 3 is expected when actionable changes are found. Review the [sample investigation](examples/investigation/downstream.md) and [partial-collection report](examples/investigation/partial.md).

For real local TCP and DNS conditions:

```bash
python -m lab.live_demo --scenario service-refused --out-dir ./lab-output
```

For authorized device collection, install `python -m pip install -e ".[cisco]"` and follow the [inventory and baseline guide](docs/INVESTIGATION.md#authorized-capture) and [SSH requirements](SECURITY.md#cisco-ios-xe).

## Validation boundaries

The tool is read-only for network devices and does not perform remediation. Routing evidence alone cannot prove an application outage. CML carrier interruption left interface state up; physical carrier loss and repeatable live error-counter increases remain unverified. IOS-XE hid the restricted command rather than issuing an explicit AAA denial. The NetBox experiment used recorded IOS-XE captures, Windows parsing uses fixtures, and ServiceNow uses simulated HTTP contracts.

[Validation details](docs/VALIDATION.md) · [IOS-XE lab plan](docs/IOSXE_LAB.md) · [Security](SECURITY.md) · [License](LICENSE)
