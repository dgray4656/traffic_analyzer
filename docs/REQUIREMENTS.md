# Traffic Analyzer — Software Requirements Specification

**Version:** 0.1.0 — Draft for review  
**Date:** 2027-01-01  
**Repository:** https://github.com/dgray4656/traffic_analyzer  
**Development branch:** `refactor/analysis-correctness`  
**Recorded baseline:** `f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a`

## 1. Purpose and scope

Traffic Analyzer measures network transit performance between two configured IP endpoints using packet observations from two locations in a network under test. Its initial use is controlled medical equipment testing under simulated mobile WAN impairments. It measures network behavior, not clinical safety or application-level acceptance.

The initial release targets manually collected, single-profile captures of approximately 100 MB–1 GB, lasting minutes to hours. Future releases should accommodate automated multi-profile tests and retrospective capture extraction.

### Requirement conventions

- **MUST:** initial-release requirement, including recommended correctness safeguards submitted for review.
- **SHOULD:** recommended capability or default, subject to design and validation.
- **FUTURE:** explicitly deferred capability.

This draft consolidates the conversational requirements into new stable identifiers. It is not a claim that the existing implementation satisfies them. Proposed defaults and unresolved decisions are listed in section 12.

## 2. Operational environment

Host A is a bedside medical unit on VLAN 247; Host B is a Linux VM on VLAN 90. The path includes PacketStorm, a mobile router and a primary lab router. Both observation points are mirrored by the same physical Cisco switch and SPAN session to one Security Onion 2.3.300 VM interface. The reverse path is symmetric in the current lab. The mobile router performs ordinary IP routing, without NAT or tunneling. IP endpoint addresses remain unchanged.

```text
Host A -- [Port 1 observation] -- PacketStorm -- Mobile router
                                                     |
Host B -- [Port 2 observation] ------------ Primary lab router

Both observation points --> same SPAN destination --> capture VM
```

The shared capture clock avoids independent capture-clock synchronization, but does not eliminate SPAN, virtualization, timestamp or capture-drop errors. The measured path is between observation points, not necessarily the complete application path.

## 3. Input and configuration

| ID | Level | Requirement |
|---|---|---|
| IN-01 | MUST | Read a combined classic PCAP containing both observation points and both directions. |
| IN-02 | SHOULD | Support PCAPNG; validate link types, timestamp resolution and interface metadata. |
| IN-03 | MUST | Preserve the six existing environment variables and validate their values before analysis. |
| IN-04 | MUST | Accept all IPv4 protocols between the configured endpoints; do not discard unknown transport protocols solely because they are unknown. |
| IN-05 | MUST | Ignore unrelated traffic and count relevant parsing/classification failures separately. |
| IN-06 | MUST | Detect malformed, truncated and unsupported records; never silently interpret missing bytes as complete data. |
| IN-07 | MUST | Operate locally without requiring internet connectivity or an external database. |
| IN-08 | SHOULD | Support optional measurement interval, correlation window, reporting interval and test metadata configuration. |

### Endpoint configuration

| Variable | Meaning in current lab |
|---|---|
| `HOST_A_IP` | Bedside unit IPv4 address |
| `HOST_B_IP` | Linux VM IPv4 address |
| `MAC_A_PORT1` | Bedside unit MAC |
| `MAC_B_PORT1` | Mobile router VLAN 247 MAC |
| `MAC_A_PORT2` | Primary lab router VLAN 90 MAC |
| `MAC_B_PORT2` | Linux VM MAC |

MAC variables describe Layer 2 identities at observation points, not necessarily the endpoint devices themselves. Existing variable names must remain compatible. IPv6 is outside the initial scope pending confirmation.

## 4. Classification and correlation

| Direction | Source MAC | Destination MAC | Observation | Role |
|---|---|---|---|---|
| A to B (uplink) | MAC_A_PORT1 | MAC_B_PORT1 | Port 1 | Sent |
| A to B (uplink) | MAC_A_PORT2 | MAC_B_PORT2 | Port 2 | Received |
| B to A (downlink) | MAC_B_PORT2 | MAC_A_PORT2 | Port 2 | Sent |
| B to A (downlink) | MAC_B_PORT1 | MAC_A_PORT1 | Port 1 | Received |

| ID | Level | Requirement |
|---|---|---|
| COR-01 | MUST | Classify using both IP direction and configured MAC pair; report endpoint traffic that cannot be classified. |
| COR-02 | MUST | Separate classification from packet identity and correlation. |
| COR-03 | MUST | Use routing-invariant packet identity, including suitable IP and transport fields and payload fingerprints; do not rely solely on five-tuple or IPv4 ID. Exclude mutable Ethernet headers, TTL and IP header checksum. |
| COR-04 | MUST | Correlate individual observations one-to-one using a configurable time window; distinguish repeated identical packets and retransmissions where evidence permits. |
| COR-05 | MUST | Identify ambiguous matches, duplicates, reordering and timestamp anomalies where observable; do not silently clamp negative delays. |
| COR-06 | MUST | Account separately for matched, unmatched sent, unmatched received, boundary-indeterminate and ambiguous observations. Keep accounting reconcilable without double counting. |
| COR-07 | MUST | Correlate across measurement boundaries and include delivery after interval end for eligible sent packets. |
| COR-08 | SHOULD | Identify late arrivals beyond the correlation window where feasible; disclose detection limits. |
| COR-09 | MUST | Handle IPv4 fragments without treating noninitial fragments as ordinary transport headers; report unsupported fragment transformations or unresolved flow associations. |

The initial packet unit is an observed IP packet (including individual fragments). Fragmentation occurring between observation points may invalidate one-to-one matching and must be flagged rather than silently counted as loss. Exact matching of indistinguishable repeated packets is not always possible.

## 5. Flow discovery and selection

| ID | Level | Requirement |
|---|---|---|
| FL-01 | MUST | Automatically discover flows without requiring separate filtered PCAP files. |
| FL-02 | MUST | Identify directional TCP/UDP flows using the five-tuple. |
| FL-03 | MUST | Provide protocol-appropriate ICMP and other IPv4 flow grouping, with protocol-number fallback. |
| FL-04 | SHOULD | Associate reverse flows into bidirectional conversations where meaningful; do not assume a five-tuple uniquely identifies an application session. |
| FL-05 | MUST | Analyze all traffic, individual flows and selected combinations, independently by direction. |
| FL-06 | SHOULD | Provide protocol, port and direction filters and deterministic flow identifiers for a given capture and configuration. |
| FL-07 | MUST | Aggregate from underlying counts and observations, not unweighted averages of flow metrics. |

## 6. Metrics

All applicable metrics must be available for each direction and selected flow scope. Missing or undefined metrics must be represented as unavailable, not zero.

| ID | Level | Requirement |
|---|---|---|
| MET-01 | MUST | Report sent, received, matched, eligible unmatched and indeterminate packet counts. |
| MET-02 | MUST | Calculate observed loss using eligible sent observations and unmatched eligible sent observations; disclose excluded ambiguous and boundary cases. |
| MET-03 | MUST | Calculate one-way transit latency from matched observation timestamps; report minimum, maximum, mean, median, standard deviation, P95 and P99. |
| MET-04 | SHOULD | Report P99.9 with sample count and appropriate interpretation. |
| MET-05 | MUST | Report measured delay variation with an explicitly defined method, distinct from configured jitter. |
| MET-06 | SHOULD | Report consecutive loss bursts, longest loss burst, arrival gaps, source transmission gaps and reordering where identifiable. |
| MET-07 | MUST | Report offered and delivered byte counts and throughput at L2, L3 and L4 payload where supported; L3 is default. |
| MET-08 | MUST | Report average and time-series throughput over explicit common measurement intervals; peak throughput must identify its bucket duration. |
| MET-09 | SHOULD | Support time-series latency, loss and throughput at configurable resolutions, including 100 ms and 1 second. |
| MET-10 | FUTURE | Estimate unique transport goodput and physical Ethernet wire utilization. |

### Throughput measurement bases

- L2: captured Ethernet frame bytes, including captured VLAN tags and FCS if present; disclose capture truncation and framing limitations.
- L3: IPv4 total length, subject to validation and capture completeness.
- L4 payload: transport payload excluding transport headers, including retransmissions; unavailable where protocol or fragmentation prevents reliable determination.
- Rates use decimal bits per second (Mbps = 1,000,000 bits/s).

Offered and delivered time-series throughput use observation timestamps at their respective points. Loss and transit latency are attributed to the sent packet cohort. Report these different time bases explicitly, including treatment of deliveries outside the measurement interval. Exact definitions and percentile conventions belong in `METRICS.md`.

## 7. Impairment profiles and metadata

Current directional PacketStorm settings (confirmed split jitter and loss):

| Profile | Added RTT | Added delay each way | Current jitter each way | Loss each way | Uplink | Downlink |
|---|---:|---:|---:|---:|---:|---:|
| P0 baseline | 0 ms | 0 ms | 0 ms | 0% | Unlimited | Unlimited |
| P1 nominal | 50 ms | 25 ms | ±5 ms | 0.25% | 10 Mbps | 100 Mbps |
| P2 busy | 100 ms | 50 ms | ±15 ms | 0.50% | 5 Mbps | 50 Mbps |
| P3 loaded | 400 ms | 200 ms | ±25 ms | 1.00% | 4 Mbps | 20 Mbps |
| P4 severely degraded | 600 ms | 300 ms | ±50 ms | 2.50% | 1 Mbps | 5 Mbps |

P5 overlays P1 or P2 with a latency spike of 200–500 ms and a sub-second interruption every 15 seconds. Directional interpretation and exact interruption behavior remain to be documented. A possible revised jitter configuration applies the original full jitter values (10, 30, 50, 100 ms) per direction; this is not yet confirmed as deployed.

| ID | Level | Requirement |
|---|---|---|
| IMP-01 | MUST | Analyze asymmetric rates, delay variation, loss and transient interruptions without requiring a fixed profile. |
| IMP-02 | SHOULD | Accept optional named profile, revision, run ID and explicit directional impairment metadata. |
| IMP-03 | MUST | Keep expected impairment values independent of measured results and matching decisions. |
| IMP-04 | SHOULD | Compare configured and measured quantities only when comparable; disclose baseline delay, offered load, statistical and rate-accounting limitations. |
| IMP-05 | FUTURE | Support timestamped profile transitions, event annotations and recovery analysis. |

## 8. Capture procedure and measurement intervals

| ID | Level | Requirement |
|---|---|---|
| CAP-01 | MUST | Support manual single-profile captures. |
| CAP-02 | MUST | Exclude unmatched observations with insufficient capture coverage from definitive loss calculations. |
| CAP-03 | SHOULD | Accept explicit measurement start/end timestamps; default to available capture coverage with boundary safeguards. |
| CAP-04 | SHOULD | Report capture time range, selected interval, timestamp anomalies and available capture-drop evidence. Unknown capture-drop status must remain unknown. |
| CAP-05 | FUTURE | Support multiple profile intervals in one capture using synchronized external event logs. |

Recommended procedure: configure and stabilize profile, start capture, allow a pre-test guard, record test start/end, retain post-test capture until traffic drains, then stop. Proposed initial guard and correlation window: 10 seconds, configurable. Queuing may exceed this window. Capture timestamps alone may not establish actual recording start/end when traffic is sparse; report coverage limitations.

## 9. Reporting and usability

| ID | Level | Requirement |
|---|---|---|
| REP-01 | MUST | Provide an interactive HTML report with directional and flow-level results. |
| REP-02 | SHOULD | Make HTML self-contained and usable offline without a server; support flow selection, layer selection, chart zoom and hover. |
| REP-03 | SHOULD | Provide CLI analysis, flow discovery and selection, terminal summaries and progress reporting. |
| REP-04 | SHOULD | Export structured JSON and Excel-compatible CSV summaries and time series. |
| REP-05 | MUST | Include metric definitions or references, units, sample counts, measurement interval and integrity warnings. |
| REP-06 | SHOULD | Record capture SHA-256, application version, effective nonsecret configuration and run metadata. |
| REP-07 | MUST | Exclude raw packet payloads from standard reports and avoid leaking secrets; warn that endpoint metadata may be sensitive. |
| REP-08 | SHOULD | Bound visualization data volume without compromising underlying metric accuracy; disclose sampling or aggregation. |
| REP-09 | FUTURE | Compare multiple runs and profiles; dedicated GUI and packet inspection are deferred. |

Proposed outputs: `report.html`, `summary.json`, `flows.csv`, `timeseries.csv`, `latency_distribution.csv`, `diagnostics.json`, `manifest.json`. Final schemas and CLI syntax are design decisions.

## 10. Performance and maintainability

| ID | Level | Requirement |
|---|---|---|
| PERF-01 | MUST | Support typical 100 MB–1 GB captures lasting minutes to hours. |
| PERF-02 | SHOULD | Stream capture records and retain compact metadata rather than complete packet payloads. |
| PERF-03 | SHOULD | Bound pending correlation state by configured windows and explicitly manage retained statistics. |
| PERF-04 | SHOULD | Generate multiple report views from one analysis run without repeated parsing. |
| PERF-05 | MUST | Benchmark processing time and peak memory for representative small-frame and large-frame captures. |
| PERF-06 | SHOULD | Support larger captures (proposed stretch target 5 GB), subject to benchmarking. |
| PERF-07 | SHOULD | Retain uv project management and separate parsing, classification, correlation, metrics and reporting responsibilities. |

No numeric runtime or memory acceptance target is established yet. Plotly/Jinja2, NumPy, Rich and pytest are candidate technologies, not mandatory dependencies. No GPU or database server is required by the initial design.

## 11. Acceptance and verification

Automated tests must precede substantive analyzer changes. Synthetic fixtures should have independently specified expected outcomes, rather than deriving expected values from the analyzer under test.

| Test | Expected acceptance result | Coverage |
|---|---|---|
| T01 Four MAC/IP combinations plus unrelated traffic | Exact classification and exclusion counts | IN, COR |
| T02 Known paired observations with controlled timestamps | Exact counts and latency within capture timestamp resolution | COR, MET |
| T03 Missing deliveries, including equal total counts with different packet identities | Correct observed loss, not absolute count difference | COR, MET |
| T04 Repeated IP IDs, identical UDP payloads and TCP retransmissions | No unjustified unique matches; ambiguity disclosed | COR |
| T05 Reordering, duplicate observations and negative timestamp differences | Appropriate diagnostics; no silent clamping | COR |
| T06 Capture starts/ends during transit; delivery after measurement end | Correct cohort accounting and indeterminate classification | CAP, COR |
| T07 TCP, UDP, ICMP, unknown protocol and IPv4 fragments | Correct grouping or explicit unsupported/ambiguous status | IN, FL, COR |
| T08 Multiple flows and directions with unequal sample sizes | Correct selected and aggregate metrics | FL, MET |
| T09 Known frame/IP/payload lengths and measurement duration | Exact byte totals and rates within numeric precision | MET |
| T10 P0–P5 synthetic scenarios, including loss bursts and interruptions | Known impairments reflected in measurements; no use of expected profile to bias results | IMP, MET |
| T11 Malformed/truncated captures and missing metadata | Clear diagnostics and no fabricated values | IN, CAP |
| T12 Offline HTML and structured exports | Consistent totals, working selection, no external network dependency or raw payload exposure | REP |
| T13 Representative 100 MB and 1 GB captures | Completion with recorded runtime and peak memory; targets set after baseline benchmarking | PERF |
| T14 Real lab baseline and impaired captures | Independent spot checks against packet inspection and lab configuration; discrepancies documented | All |

Synthetic validation does not prove capture fidelity or medical device suitability. Real lab validation is required before relying on results for test decisions.

## 12. Open decisions and proposed defaults

| Item | Current proposal / unresolved question |
|---|---|
| Correlation window | 10 seconds; validate against PacketStorm queue behavior. |
| Reporting interval | 1 second default; 100 ms optional. |
| Boundary guard | 10 seconds minimum recommendation; extend if queues have not drained. |
| Jitter statistic | Define delay variation and aggregation in METRICS.md; verify PacketStorm jitter distribution semantics. |
| Rate enforcement | Verify PacketStorm accounting layer and queue limits. |
| P5 | Verify spike direction, interruption/drop versus buffering behavior and event timestamps. |
| Revised jitter | Confirm whether full per-direction jitter is deployed and record profile revision. |
| Capture formats | Confirm PCAPNG and link-type requirements against actual lab exports. |
| IPv6 | Not established as a requirement; initial scope IPv4. |
| Matching ambiguity | Define deterministic policy, diagnostic accounting and late-arrival detection limits. |
| Reporting | Confirm CLI compatibility, export schemas and HTML performance limits. |
| Performance | Establish measurable runtime/memory targets after benchmark. |
| Baseline | Reverify repository contents and branch head before changes; no repository access or tests performed in preparing this draft. |

## 13. Development sequence

1. Review and approve this requirements draft.
2. Create `DESIGN.md`, `METRICS.md`, `TEST_PLAN.md` and `ROADMAP.md`.
3. Reverify baseline and existing behavior; map gaps to requirements.
4. Build independent fixtures and regression tests.
5. Correct parsing, classification, correlation and metrics.
6. Add flow selection, CLI/configuration and exports.
7. Implement interactive HTML reporting.
8. Benchmark and validate against actual lab captures.
9. Finalize documentation and release readiness.

No source code changes are authorized by this document alone. Implementation decisions should be reviewed against the approved requirements and test plan.
