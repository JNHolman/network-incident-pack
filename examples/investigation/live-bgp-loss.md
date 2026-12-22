# Network investigation

**HIGH** · live · 3/3 devices complete

Baseline `af4a1b99-eb6a-4e47-a034-bbb8ad447dd1` · Current `5692bf78-1a89-4d01-b7f5-cc7539d26cae`

## Probable causes

- core BGP peer 192.0.2.1 loss may explain missing routes (1) (low confidence, F0003, F0004)

## Confirmed observations

- F0001 · branch · 203.0.113.0/24 · route missing
- F0003 · core · 203.0.113.0/24 · route missing
- F0004 · core · 192.0.2.1 · bgp adjacency lost (established → idle (admin))
- F0005 · edge · 192.0.2.2 · bgp adjacency lost (established → idle)
- F0002 · branch · 192.0.2.5 · bgp prefix reduction (1 → 0)

## Potential downstream impact

- No corroborated downstream dependency.

## Evidence limitations

- Baseline topology disabled.
- Current topology disabled.
- Capture windows do not establish event order. Application reachability was not tested.
