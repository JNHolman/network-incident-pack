# Network Incident Pack 4.0.1

This maintenance update preserves the CLI, dependencies, host report schema v2 and snapshot and investigation schemas v1. Netmiko remains optional.

## What changed

- Concurrent IOS-XE sessions keep raw transcripts out of debug logs. Duplicate interface or BGP identities fail the affected command while preserving other observations.
- HTTP failures omit remote response bodies and transport exception text. Credential checks cover multiline authorization values, client secrets and refresh tokens.
- ServiceNow updates require a single confirmed incident. The application checks report encoding and output access before appending work notes. Subsequent reporting or callback failures retain the delivery outcome. Reads retain bounded retries and writes still get one attempt.
- Ambiguous NetBox links cannot support cross-device attribution. Partial captures lower confidence. Repeated next hops share one lookup within an investigation.
- Host diagnostics recognize Linux ping error counts, avoid unsupported reachability claims and reject non-finite TCP timeouts.

## Upgrade checks

Remove duplicate keys from JSON and YAML inventories. The host-side NetBox lookup requires an exact device name, a count of one and no next page. Saved snapshots with conflicting interface identities are rejected. If a ticket update is confirmed or uncertain and reporting fails, inspect the work notes before retrying.

## Validation

The maintenance suite covers Python 3.10, 3.11 and 3.12. Each Cisco-enabled environment passed 310 tests. Each base environment passed 304 tests and skipped six that require Netmiko.

Offline replay reproduced the JSON content, Markdown and exit codes of 18 recorded IOS-XE investigations and six NetBox comparisons. The [original v4.0.0 evidence and lab limitations](RELEASE-4.0.0.md#limits-of-the-evidence) still apply. This update used recorded evidence and simulated integrations. Simultaneous live SSH and NetBox collection, physical carrier loss, repeatable counter growth and explicit AAA denial remain unverified in the lab.
