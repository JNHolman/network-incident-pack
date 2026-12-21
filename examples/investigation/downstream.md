# Network investigation

**HIGH** · synthetic · 3/3 devices complete

Baseline `00000000-0000-4000-8000-000000000001` · Current `00000000-0000-4000-8000-000000000002`

## Probable causes

- Shared link disruption between core GigabitEthernet1 and edge GigabitEthernet1 (high confidence, F0002, F0007)
- core GigabitEthernet1 disruption may explain loss of BGP peer 192.0.2.1 (medium confidence, F0002, F0005, F0006)
- core BGP peer 192.0.2.1 loss may explain missing routes (1) (medium confidence, F0005, F0006)

## Confirmed observations

- F0001 · branch · 203.0.113.0/24 · route missing
- F0002 · core · GigabitEthernet1 · interface down
- F0003 · core · 192.0.2.0/30 · route missing
- F0004 · core · 192.0.2.2/32 · route missing
- F0005 · core · 203.0.113.0/24 · route missing
- F0006 · core · 192.0.2.1 · bgp adjacency lost (established → idle)
- F0007 · edge · GigabitEthernet1 · interface down
- F0008 · edge · 192.0.2.0/30 · route missing
- F0009 · edge · 192.0.2.1/32 · route missing

## Potential downstream impact

- branch may have lost reachability to 203.0.113.0/24 via core (medium confidence, F0005, F0001)

## Evidence limitations

- Capture windows do not establish event order. Application reachability was not tested.
