# Network Incident Pack

[![CI](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/ci.yml)
[![CodeQL](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml/badge.svg)](https://github.com/JNHolman/network-incident-pack/actions/workflows/codeql.yml)
[Release v4.0.0](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

When a network outage disrupts a business, finding the problem often means connecting to multiple devices, running troubleshooting commands and manually piecing together what happened.

I built Network Incident Pack to automate that process. It collects network evidence, identifies what changed, investigates how failures may be connected and produces reports engineers can use to troubleshoot an incident. By automating evidence collection and comparison, engineers can spend less time gathering information and more time isolating failures.

The project combines Python automation, Cisco network infrastructure, routing analysis, cloud diagnostics and enterprise integrations.

In a live Cisco lab, the tool collected evidence from three routers, analyzed the changes and generated an incident report in **1.53 seconds** after the fault was established.

## Investigating a network outage

I built a Cisco Modeling Labs environment with three Catalyst 8000V routers running IOS-XE 17.15.01a and an Ubuntu collector connected through a separate management network.

![Cisco lab topology: edge, core and branch routers with a separate management network](assets/cml-topology.jpg)

*Cisco lab: the collector connects to each router through a separate management network, allowing it to gather evidence even when the routing path fails.*

In this network, the branch depends on the core router to reach a destination advertised by the edge router.

The routers exchange this information using Border Gateway Protocol (BGP). If that exchange fails, a router can lose its path to a destination even though the router itself is still operational.

I captured a healthy baseline and shut down the BGP connection between edge and core to see whether Network Incident Pack could identify the resulting changes across the network.

![Live BGP investigation showing five findings across three routers](assets/cml-bgp-investigation.jpg)

*Live investigation: evidence from three routers reveals five routing changes in 1.53 seconds.*

The investigation collected evidence from all three routers:

- Edge lost its BGP adjacency with core.
- Core lost its BGP adjacency with edge.
- Core lost the route to `203.0.113.0/24`.
- Branch lost the same route.
- Branch maintained its BGP adjacency with core, but its received prefix count dropped to zero.

The important distinction is that the branch router was still communicating with the core but had lost its previously learned path to the destination.

The investigation identified the core BGP peer loss as a possible explanation for its missing route, with low confidence. Establishing the potential downstream dependency required additional information about how the routers were connected.

**[Read the actual live investigation report](examples/investigation/live-bgp-loss.md)** — the original sanitized Markdown output from the v4.0.0 evidence archive.

## Connecting related failures

Two routers losing the same route does not necessarily mean one caused the other to lose it. I integrated NetBox, a network inventory platform that documents devices and their connections, to help establish that relationship.

In this lab, the branch relied on a route through the core. When both routers lost that route, NetBox helped the tool establish a possible connection between the two failures.

For this separate test, I combined recorded Cisco lab captures with a live NetBox 4.2.9 API. The inventory matched three routers, 13 interfaces, eight IP assignments and two reciprocal network links. Before the failure, the branch router’s routing table showed `203.0.113.0/24` through next hop `192.0.2.5`. The correlation engine matched that address to the core router and verified the documented link.

The resulting investigation reported:

> branch may have lost reachability to 203.0.113.0/24 via core (medium confidence, F0003, F0001)

The confidence level describes how strongly the evidence supports the conclusion. The finding IDs (F0003 and F0001) point to the specific route changes in the report.

I then removed a valid inventory match to see whether the tool would still make that connection with incomplete information.

| Investigation result | Complete topology | Partial topology |
|---|---|---|
| Core BGP peer loss as possible cause | Medium confidence | Low confidence |
| Potential downstream branch impact | Identified | Suppressed |
| Topology coverage | Complete | Partial |
| Exit code | 3 — actionable findings | 1 — incomplete coverage |

The tool withheld the downstream conclusion when it could no longer verify the relationship between the devices. It also identified the missing inventory coverage.

That behavior is deliberate. An incorrect diagnosis can send engineers toward the wrong part of the network.

The complete NetBox validation covered healthy controls, BGP loss, prefix withdrawal, missing inventory and restored inventory. All six sanitized comparisons reproduced their findings, evidence references, confidence levels and exit codes.

[NetBox validation results](docs/VALIDATION.md#netbox)

## What an investigation produces

The output is a structured incident report rather than a collection of troubleshooting command transcripts.

| Report component | Purpose |
|---|---|
| Confirmed observations | Identify what changed |
| Possible causes | Explain what may have contributed to the failure |
| Downstream impact | Identify potentially affected network paths |
| Confidence and evidence references | Show what supports each inference |
| Collection coverage | Identify information that could not be obtained |

Markdown reports are designed for engineers reviewing incidents. JSON reports provide structured output for other automation workflows.

Saved snapshots also allow investigations to be reproduced offline.

[Synthetic investigation example](examples/investigation/downstream.md) · [Synthetic partial collection example](examples/investigation/partial.md)

## Architecture

```mermaid
flowchart TD
    subgraph Network[Multi-device investigation]
        A[Selected Cisco IOS-XE devices] --> B[Read-only SSH collection]
        B --> C[Current snapshot]
        D[Operator-selected baseline] --> E[Comparison and correlation]
        C --> E
        N[NetBox topology] -. Optional .-> E
    end
    subgraph Host[Host diagnostics]
        I[NetBox inventory] -. Optional .-> F[Target resolution]
        F --> G[Evidence collection]
        G --> H[Reachability and service analysis]
        H --> K[Report enrichment]
        J[Azure ARM] -. Optional .-> K
    end
    E --> L[Investigation reports]
    K --> M[Host diagnostic reports]
    M -. Explicit opt-in .-> S[ServiceNow work notes]
```

The project has two independent diagnostic workflows.

| Workflow | Evidence | Analysis |
|---|---|---|
| Multi-device investigation | Interfaces, counters, IPv4 routes and BGP neighbors | Network changes, possible causes and downstream dependencies |
| Host diagnostics | DNS, ICMP, traceroute, TCP, routing tables, interfaces, neighbors and sockets | Network reachability, service health and collection quality |

Both produce JSON and Markdown reports. External integrations provide additional context without becoming prerequisites for core troubleshooting.

The CLI separates collectors, parsers, analysis, integrations and report writers into reusable Python services.

## Engineering decisions

### Collect concurrently without losing evidence

I chose bounded parallel collection because network troubleshooting involves waiting on multiple independent devices and commands.

A slow or unreachable router should not prevent the rest of the investigation from completing. Worker limits, command timeouts and selective retries control collection behavior while preserving successful results.

In two healthy three-router lab runs, parallel collection completed in 1.542 seconds compared with 2.674 seconds for serial collection — approximately 42% less execution time.

### Compare against a previous state

A routing table or interface counter provides limited context on its own. Comparing it against a previous snapshot makes it possible to identify what actually changed.

I designed the comparison engine to:

- Maintain consistent device and interface identities.
- Preserve multiple routing next hops.
- Distinguish an empty routing table from an unsuccessful collection.
- Account for interface counter resets without reporting false counter increases.

These distinctions prevent collection failures and normal device behavior from becoming misleading incident findings.

### Correlate changes without overstating the cause

The correlation engine matches missing prefixes and previously observed next hops against documented reciprocal interface relationships. Confirmed observations remain separate from inferred causes, with evidence references supporting each inference.

### Protect infrastructure and incident data

The tool is designed for read-only network investigation.

Cisco collection uses verified SSH host keys, explicitly selected devices and an allowlist of read-only diagnostic commands. Netmiko is optional, and NetBox inventory cannot expand the authorized SSH target list. NetBox integration uses verified HTTPS and read-only API requests.

Host diagnostics retain original command output for review. Cisco collection retains structured observations instead of raw device transcripts.

Reports are validated against versioned schemas, recognizable credentials are redacted and concurrent runs reserve separate output filenames.

I also separated API read retries from ServiceNow writes. If delivery of a work-note update cannot be confirmed, the local report is preserved and the update is marked uncertain instead of automatically risking a duplicate note.

[Engineering and architecture](docs/ENGINEERING.md) · [Security policy](SECURITY.md)

## Host and cloud diagnostics

Not every unavailable application is caused by a network outage.

A server can be reachable while an individual service is unavailable. I designed the host diagnostic workflow to evaluate network reachability, service health and collection quality independently.

<img src="assets/network-incident-pack-demo.gif" alt="Live local diagnostic: one TCP port connects, another refuses the connection; reachability remains healthy while service health is degraded" width="720">

The demo tests two local services: one accepts the connection, the other refuses it. The host remains reachable, but the report identifies the service failure and marks overall health as degraded.

### Azure infrastructure

I extended the validation to an Ubuntu virtual machine in Azure, running the investigation from an external macOS client. An Azure network security group (NSG) controlled which connections were allowed.

| Port | Network and service condition | Observed result |
|---|---|---|
| 8080 | Allowed by NSG; service listening | Successful TCP connection |
| 8081 | Allowed by NSG; no listener (separate test) | External timeout; guest capture showed TCP reset |
| 8443 | Blocked by NSG | External timeout; no test packets reached guest |

The main diagnostic run checked ports 8080 and 8443.

```text
Ping:          FAILED — 100% packet loss
Traceroute:    Target not reached
TCP/8080:      Connected
TCP/8443:      Timeout

Overall:       DEGRADED
Reachability:  HEALTHY
TCP health:    DEGRADED
```

Ping alone would have suggested that the virtual machine was unreachable. The successful TCP connection established that the network path to an accessible service was still working.

Azure Resource Manager enrichment provided additional infrastructure context, including the virtual machine, network interface, virtual network, subnet and network security group.

[Azure live validation evidence](examples/azure_validation.md)

### ServiceNow

Host diagnostic reports can be added to ServiceNow incident work notes through an explicit opt-in.

The integration uses simulated HTTP contract tests to verify successful updates, rejected requests and uncertain delivery.

[Synthetic host diagnostic report](examples/sample_output.md)

## Live validation results

I tested the multi-device investigation workflow against healthy network conditions, routing failures, interface changes and incomplete device collection.

| Cisco lab scenario | Execution time | Observed result |
|---|---:|---|
| Healthy baseline | 1.542s | Zero findings |
| BGP adjacency loss | 1.530s | Five observations |
| Prefix withdrawal | 1.552s | Route loss with BGP established |
| Administrative interface shutdown | 1.644s | Interface and routing changes |
| Management connectivity loss | 5.802s | Partial collection; remaining evidence preserved |
| Restricted routing command | 1.516s | Missing evidence identified |
| Restored network | 1.519s | Three complete devices; zero findings |

Execution times include evidence collection, analysis and report generation after each lab condition was established.

**All 18 live investigations reproduced identical reports and exit codes during offline replay.**

[Release validation](docs/RELEASE-4.0.0.md#validation) · [Download sanitized evidence](https://github.com/JNHolman/network-incident-pack/releases/download/v4.0.0/network-incident-pack-v4.0.0-evidence.zip)

## Automated testing and release verification

GitHub Actions validates six installation configurations across Python 3.10, 3.11 and 3.12, with and without the optional Cisco dependencies, on pull requests and main-branch pushes.

| Installation profile | Release test results |
|---|---|
| Cisco-enabled | 282 passing tests per configuration |
| Base | 277 passing tests and five expected skips per configuration |

Additional checks cover installed CLI behavior, mock-mode isolation, live loopback diagnostics, Ruff, CodeQL, pull request dependency review and release archive verification against tracked Git contents.

All nine hosted checks on the merged release tree passed.

[GitHub Actions](https://github.com/JNHolman/network-incident-pack/actions) · [Release v4.0.0](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0)

## Getting started

Install Python 3.10 or later, then clone the repository and open its directory:

```bash
git clone https://github.com/JNHolman/network-incident-pack.git
cd network-incident-pack
```

Alternatively, extract the source ZIP from [release v4.0.0](https://github.com/JNHolman/network-incident-pack/releases/tag/v4.0.0) and run the commands from the extracted source directory.

### Run an offline investigation

```bash
python -m pip install -e .
incident-pack investigate --mock --mock-scenario downstream
```

Exit code 3 indicates the expected actionable findings.

### Compare saved network snapshots

```bash
incident-pack compare \
  --baseline examples/investigation/baseline.json \
  --current examples/investigation/incident.json
```

### Run a live local diagnostic

```bash
python -m lab.live_demo \
  --scenario service-refused \
  --out-dir ./lab-output
```

### Collect from authorized Cisco devices

```bash
python -m pip install -e ".[cisco]"
```

Follow the [authorized capture guide](docs/INVESTIGATION.md#authorized-capture) and [Cisco SSH security requirements](SECURITY.md#multi-device-snapshots-and-investigations).

## Documentation and evidence

| Category | Resources |
|---|---|
| Engineering and architecture | [Engineering decisions](docs/ENGINEERING.md) · [Investigation guide](docs/INVESTIGATION.md) |
| Examples and demonstrations | [Live BGP investigation report](examples/investigation/live-bgp-loss.md) · [Synthetic network investigation](examples/investigation/downstream.md) · [Synthetic partial collection](examples/investigation/partial.md) · [Synthetic host report](examples/sample_output.md) |
| Validation and release evidence | [Validation results](docs/VALIDATION.md) · [Cisco lab guide](docs/IOSXE_LAB.md) · [Azure evidence](examples/azure_validation.md) · [Release documentation](docs/RELEASE-4.0.0.md) |
| Security and usage | [Security policy](SECURITY.md) · [Authorized capture](docs/INVESTIGATION.md#authorized-capture) |

## License

See [LICENSE](LICENSE).
