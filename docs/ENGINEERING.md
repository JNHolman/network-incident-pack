# Engineering and Architecture

This document explains how Network Incident Pack is put together and why the main engineering choices were made. The goal is to keep the design understandable to an engineer reviewing the project without turning the documentation into an implementation manual.

## Host diagnostic workflow

```mermaid
flowchart TD
    A[CLI or Python caller] --> B[Resolve target and policy]
    B --> C[Collect host and network evidence]
    C --> D[Parse supported results]
    D --> E[Evaluate health]
    E --> F[Sanitize + validate evidence]
    F --> G[Optional external integrations]
    G --> H[Sanitize + validate final report]
    H --> I[JSON + Markdown output]
    B --> J[Optional NetBox lookup]
    G --> K[Azure ARM context]
    G --> L[ServiceNow work-note update]
```

The CLI is only an entry point. The reusable application service performs the actual workflow.

## Multi-device investigation workflow

```mermaid
flowchart TD
    A[Explicitly selected IOS-XE devices] --> B[Bounded read-only SSH collection]
    B --> C[Normalize observations and record coverage]
    C --> D[Current snapshot]
    E[Operator-selected baseline] --> F[Compare snapshots]
    D --> F
    N[Optional NetBox topology] --> F
    F --> G[Confirmed changes and evidence-backed inferences]
    G --> H[JSON and Markdown investigation reports]
```

The snapshot workflow records UTC capture windows, per-command coverage, interface state and counters, IPv4 routes and BGP neighbors. Each device has its own collection session; bounded concurrency allows successful devices to remain available when another device fails.

The investigation workflow compares stable device and interface identities, preserves multiple routing next hops, distinguishes missing evidence from an observed empty table and accounts for counter resets. Confirmed observations remain separate from possible causes and downstream impact. Incomplete evidence limits attribution rather than being treated as proof of a failure.

Optional NetBox enrichment uses explicit device IDs and reciprocal interface relationships. Matching prior next hops and missing prefixes can support a downstream dependency; partial topology suppresses cross-device attribution. Inventory does not expand the authorized SSH target list.

Saved snapshots can be compared offline without contacting devices. Snapshot and investigation reports use separate v1 schemas; host reports retain schema v2. Multi-device investigations do not perform remediation or send work notes to ServiceNow.

See the [investigation guide](INVESTIGATION.md) and [release validation](RELEASE-4.0.0.md#validation).

## What each host diagnostic stage is doing

### 1. Resolve the target and effective policy

A run can start from a direct IP/hostname, local YAML/JSON inventory, or a read-only NetBox device lookup.

Configuration precedence is explicit:

```text
CLI override -> device -> site -> global defaults
```

That keeps the effective DNS name, ports, timeouts, retry limits, and worker limits predictable.

### 2. Collect evidence

The live path gathers the same first-pass information an engineer would normally collect manually:

- interfaces
- routing table
- ARP/neighbor cache
- ping
- traceroute/tracert
- local socket state
- requested TCP service checks
- DNS resolution

Independent I/O work uses bounded thread pools so slow checks do not have to run one after another. Worker counts, timeouts, port counts, and retry counts are capped.

### 3. Parse without throwing away the original evidence

Supported command output is normalized into cross-platform structures that the health engine can evaluate consistently.

The original host command output is also retained. Raw IOS-XE transcripts are discarded after parsing. Structured data is useful for automation, but the raw evidence is still valuable during escalation or when a parser does not capture every detail an engineer wants to inspect.

### 4. Evaluate the evidence together

The health engine does not allow one protocol to decide every outcome.

Examples:

- a failed ping does not automatically mean the target is unreachable when TCP succeeds
- a TCP refusal means the requested service failed, while the returned RST still proves Layer 4 reachability
- an intermediate traceroute timeout does not fail the route when the destination is reached
- missing collector data affects collection completeness separately from target health

This is why the report keeps **reachability**, **service health**, and **collection quality** separate.

### 5. Sanitize and validate before external handoff

Reports use a versioned schema. Before an external handoff, the application checks required fields, collection-summary consistency, JSON serialization, and forbidden secret-bearing fields.

Recognizable credential content is redacted before the report is sent to another system.

### 6. Add optional integrations, then validate again

External systems are deliberately additive rather than required.

- **NetBox** can resolve device/inventory context and is read-only.
- **Azure ARM** can add VM, NIC, IP, VNet, subnet, and NSG context and is read-only.
- **ServiceNow** is the only write integration and updates work notes only when explicitly requested.

A cloud-hosted target still goes through the same network checks. Azure metadata adds control-plane context; it does not replace packet-path evidence.

The application sanitizes and validates Azure context or error details before rendering ServiceNow work notes. It checks the final report again before writing JSON and Markdown.

Writers reserve a shared filename stem for both files with an exclusive `.lock` file. Concurrent runs skip occupied stems and add a numeric suffix. Each file is published atomically. An interrupted run can leave a single report or a stale reservation, which later runs skip.

## Why the implementation is split into modules

The main boundaries are intentionally straightforward:

- `incidentpack/cli.py` — terminal argument parsing and presentation
- `incidentpack/application.py` — reusable workflow orchestration
- `incidentpack/inventory.py` and `config.py` — target/configuration resolution
- `incidentpack/evidence.py` — live/mock evidence assembly
- `incidentpack/collectors/` — host commands and TCP checks
- `incidentpack/parsers/` — cross-platform structured parsing
- `incidentpack/health.py` — deterministic health decisions
- `incidentpack/integrations/` — NetBox, Azure ARM, ServiceNow, and shared HTTP behavior
- `incidentpack/reporting/` — schema validation, Markdown rendering, and atomic output
- `incidentpack/scenarios.py` — deterministic edge-case scenarios

Keeping the CLI thin makes the workflow callable from Python and easier to test without driving terminal arguments.

## Key design choices

### Bounded concurrency instead of unlimited parallelism

Network and host checks spend much of their time waiting on I/O. Running independent checks concurrently reduces collection time, but the worker pool is bounded so a large request cannot create unlimited threads.

Result ordering is restored before reporting so the output remains deterministic.

### Selective retries instead of retrying every failure

NetBox, Azure and ServiceNow reads retry transient failures with bounded backoff. A ServiceNow work-note append gets one PATCH attempt because repeating it can duplicate a note.

The report records `updated` when ServiceNow confirms the incident and `failed` for lookup failures or explicit rejections. If the write may have succeeded but confirmation is missing, the report records `uncertain`. Both failure and uncertainty return exit code 1 and preserve local reports. Check the incident's work notes before retrying an uncertain update.

A TCP connection refusal is different: the remote side already answered. Retrying it immediately usually adds delay without changing the meaning of the evidence, so it is recorded as a service failure rather than treated like a transient timeout.

### Optional IOS-XE collection

The application uses one resolved target for host diagnostics and optional device collection. With multiple workers the built-in host, TCP and SSH tasks share a single bounded pool. The device task owns one SSH session and reads commands sequentially. Single-worker runs and custom host collectors run serially. Mock runs skip SSH before loading credentials or Netmiko.

The per-command timeout defaults to 15 seconds (maximum 60) and the device budget defaults to 60 seconds (maximum 180). Set them with `--iosxe-timeout` and `--iosxe-budget`. These bounds control SSH operations and scheduling. They cannot forcibly interrupt every operating-system or driver call. Each command is limited to 2 MiB and 10,000 records.

The optional schema v2 `device_evidence` object holds interfaces, default-table IPv4 paths and BGP neighbors. Host health and collection counts keep their existing meaning. A denied or unparseable command leaves other observations available. A lost session or read timeout stops further commands. An explicitly unconfigured BGP process is a valid observation. Cumulative interface errors do not establish an active fault. A BGP peer with zero received prefixes can still be established.

### Raw plus structured evidence

The parser output gives the application stable fields to reason about. For host diagnostics, raw command output gives the engineer the original evidence. IOS-XE collection retains structured observations rather than raw transcripts.

The host workflow keeps both because incident automation should make evidence easier to use, not remove the ability to inspect it.

### External systems remain optional

The core troubleshooting workflow does not depend on NetBox, Azure, or ServiceNow being available. That keeps a failure in an external API from becoming a requirement for basic network evidence collection.

### Release artifacts come from Git

Release ZIPs are built from the tracked Git tree instead of copying the maintainer's working directory. Local virtual environments, caches, generated reports, and repository metadata therefore cannot accidentally enter a release archive simply because they exist on disk.

## Scope

Network Incident Pack supports host-side incident triage and read-only multi-device IOS-XE investigations.

It is not intended to become:

- a full network-management system
- a device-configuration platform
- an infrastructure-provisioning tool
- a replacement for packet captures, device telemetry, or an engineer's deeper investigation

The value of the project is repeatable evidence collection, consistent interpretation, network change correlation and a clear incident handoff.
