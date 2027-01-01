# Traffic Analyzer — Technical Design

**Version:** 0.1.0 — Draft for review  
**Date:** 2027-01-01  
**Branch:** `refactor/analysis-correctness`  
**Original code baseline:** `f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a`  
**Requirements checkpoint:** `12eb359`  
**Authoritative requirements:** [REQUIREMENTS.md](REQUIREMENTS.md)

## 1. Scope and design principles

This document proposes the target architecture for the initial single-profile IPv4 analyzer. It does not describe verified existing code or authorize implementation changes. The existing source, dependency versions, entry points and behavior must be audited before migration. METRICS.md and TEST_PLAN.md will finalize statistical conventions and independent acceptance fixtures.

Prioritize measurement correctness, explicit uncertainty, reproducibility, local operation and bounded resource use. Preserve the six environment variables and uv workflow. Do not use configured impairment values to infer packet identity or force measured results toward expectations. The tool measures observed network transit, not clinical safety or application acceptance.

## 2. System architecture

```mermaid
flowchart TD
    A[Combined PCAP or PCAPNG] --> B[Capture reader and validation]
    C[Validated endpoint configuration] --> D[Classifier]
    B --> D
    D --> E[Normalized packet observation]
    E --> F[Flow registry and fragment association]
    F --> G[Correlation engine]
    F --> H[Observation byte and time counters]
    G --> I[Outcome and latency accumulators]
    H --> J[Analysis result and diagnostics]
    I --> J
    K[Measurement interval and test metadata] --> J
    J --> L[CLI summary]
    J --> M[JSON and CSV exports]
    J --> N[Offline interactive HTML]
```

Configuration, capture coverage and measurement interval are available to all relevant stages; profile expectations are available only to reporting. Diagnostics are collected throughout. A run produces one canonical analysis result; renderers do not independently calculate packet matches.

### Proposed package layout

```text
traffic_analyzer.py              # legacy compatibility launcher if needed
src/traffic_analyzer/
    __init__.py
    __main__.py
    cli.py
    config.py
    models.py
    capture.py
    decode.py
    classify.py
    fingerprint.py
    fragments.py
    flows.py
    correlate.py
    metrics.py
    analysis.py
    diagnostics.py
    reporting/
        __init__.py
        terminal.py
        json_export.py
        csv_export.py
        html.py
        templates/report.html.j2
        assets/report.js
tests/
    unit/
    integration/
    fixtures/
    performance/
docs/
```

Names and src layout are proposals. Avoid a module/package import collision with the existing script: verify entry points and migrate the launcher or rename it if necessary. Keep public CLI compatibility where feasible. Use typed interfaces and small pure functions for decoding, classification and metric math; keep I/O at boundaries. No plugin framework, database server, GPU or concurrency requirement.

## 3. Configuration and CLI (IN, CAP, IMP, REP)

Retain `HOST_A_IP`, `HOST_B_IP`, `MAC_A_PORT1`, `MAC_B_PORT1`, `MAC_A_PORT2`, `MAC_B_PORT2`. Validate IPv4 syntax, distinct endpoint IPs, canonical six-byte MACs and uniqueness of classification keys. Reject contradictory mappings; do not assume every MAC must be globally distinct if the mapping is still unambiguous.

Proposed precedence: explicit CLI options > process environment > explicitly selected dotenv file (or documented project default) > built-in defaults. Optional TOML run metadata is separate from endpoint settings. Never dump the full environment. Record effective nonsecret settings and their sources.

| Parameter | Proposed default |
|---|---|
| Correlation window | 10 seconds |
| Time bucket | 1 second; allow 100 ms |
| Timestamp reorder tolerance | 0 initially; configurable after capture validation |
| Measurement interval | Available capture coverage, with boundary safeguards |
| Throughput display | L3 |
| Output | Explicit run directory; refuse accidental overwrite |

Illustrative commands (not implemented):

```sh
uv run traffic-analyzer capture.pcap --list-flows
uv run traffic-analyzer capture.pcap --output reports/P1-run-003
uv run traffic-analyzer capture.pcap --flows 1,2 --direction a-to-b
uv run traffic-analyzer capture.pcap --bucket-ms 100 --max-delay-ms 10000
```

Allow UTC start/end timestamps with offsets; reject ambiguous local times. Use half-open intervals [start,end). Validate positive durations and resource limits. Flow IDs are capture-specific. CLI syntax and legacy compatibility require baseline audit. Proposed exit codes: 0 completed (warnings possible), 2 invalid arguments/configuration, 1 fatal processing failure. Explicit partial status if a report is intentionally incomplete.

Example optional metadata:

```toml
[test]
run_id = "P1-run-003"
profile = "P1"
profile_revision = 1
[impairment.uplink]
added_delay_ms = 25
jitter_ms = 5
loss_percent = 0.25
rate_limit_mbps = 10
[impairment.downlink]
added_delay_ms = 25
jitter_ms = 5
loss_percent = 0.25
rate_limit_mbps = 100
```

This example uses current split jitter, not the proposed full directional jitter. Metadata is optional and does not influence correlation.

## 4. Capture reading and decoding (IN-01–06)

Use a streaming reader adapter around dpkt where supported. Detect file format by magic bytes, not extension. Preserve integer timestamp units (prefer nanoseconds with original resolution recorded), record index, captured length, original length, link type and interface identifier. Verify whether dpkt exposes all required metadata; use a narrow reader extension or alternative if necessary. Do not reconstruct precision from binary floating point when raw timestamp fields are available.

Classic Ethernet PCAP is mandatory. PCAPNG is recommended; validate per-interface link type, timestamp resolution and offsets, and reject incompatible clock domains. Non-Ethernet records cannot establish the required MAC classification and must be explicitly unsupported. Handle VLAN stacks, IPv4 options, header lengths, total length, fragmentation and Ethernet padding. Validate bounds before accessing transport fields. Do not treat checksum offload artifacts as definitive corruption; count anomalies separately.

Separate malformed records, truncated records, unsupported link types, unrelated traffic and relevant unclassifiable traffic. A truncated record may contribute a known captured-byte count but cannot supply a complete payload fingerprint. Preserve field validity flags; never substitute zero for missing lengths. Fatal structural corruption must not silently yield a successful complete report.

## 5. Classification (COR-01–02)

| IP direction | Ethernet source | Ethernet destination | Point | Role |
|---|---|---|---|---|
| A→B | MAC_A_PORT1 | MAC_B_PORT1 | 1 | Sent |
| A→B | MAC_A_PORT2 | MAC_B_PORT2 | 2 | Received |
| B→A | MAC_B_PORT2 | MAC_A_PORT2 | 2 | Sent |
| B→A | MAC_B_PORT1 | MAC_A_PORT1 | 1 | Received |

Filter by exact endpoint IP pair, then look up the MAC pair with IP direction. VLAN IDs are diagnostics, not mandatory identity keys. Never infer observation point from TTL alone. Record unexpected MAC combinations and TTL changes as diagnostic evidence. The expected two routed hops are a lab assumption, not a matching constraint.

## 6. Packet identity and fragmentation (COR-03, COR-09)

Construct a versioned canonical identity using direction, IPv4 source/destination, protocol, identification, fragment offset and MF flag, IP payload length and a digest of the complete IP payload. Use a fixed binary encoding with explicit lengths and a 128-bit BLAKE2b digest (proposed). TCP/UDP ports, TCP sequence/acknowledgment and ICMP identifiers are available from decoded headers; hashing the full IP payload includes them without retaining raw data. Exclude Ethernet headers, VLAN tags, TTL, IPv4 header checksum and mutable IP options from identity. Do not include DSCP/ECN as strict keys. Record header differences separately.

This strict identity assumes ordinary routing without payload changes. Transport checksum changes, middlebox rewriting, IP ID rewriting and fragmentation between points may defeat matching. Do not silently fall back to a weak five-tuple match. An optional diagnostic secondary index may identify possible transformations, never certify delivery. Hash collision risk is small but nonzero; identical input packets are a much more important ambiguity source.

For fragments, correlate unchanged fragments independently. Associate noninitial fragments to a flow using direction, IP endpoints, protocol and IP ID with bounded temporal state; buffer compact unresolved metadata until association is unique or expires. Detect overlapping fragments, reused IDs and conflicting first fragments. Use an explicit unresolved fragment flow when association is uncertain. Do not reconstruct application payloads initially. L4 payload metrics for fragmented traffic are unavailable unless independently validated. Suspected in-path fragmentation makes affected loss estimates unreliable; flag or exclude affected cohorts where identifiable, and disclose undetectable transformations.

## 7. Correlation engine (COR-04–08, CAP-02)

### 7.1 Model

A sent observation at time s and received observation at time r are candidates if identity matches and 0 <= r-s <= W, where W is the configured maximum transit window. The same observation may participate in at most one accepted match. Capture record order is not a substitute for timestamp order. No expected delay, FIFO assumption or impairment profile is used to select a match.

Maintain per-identity pending queues and a global expiration structure. A bounded timestamp reorder buffer may be enabled; watermark = greatest timestamp seen minus configured reorder tolerance. Records older than the finalized watermark are diagnosed and must invalidate affected results or trigger a rerun with a larger tolerance. Do not silently discard them. Negative differences are never clamped; report plausible reversed observations separately as timestamp anomalies, not accepted positive-latency matches.

### 7.2 Conservative ambiguity policy

Treat candidates as edges in a bipartite graph of sent and received observations. Accept an isolated one-to-one component only once no future observation can extend it within W and the reorder tolerance. Components with multiple plausible edges are ambiguous in the initial implementation; do not greedily choose the earliest or nearest timestamp. Even a unique maximum-cardinality matching can depend on assuming no simultaneous loss and duplication; do not use that assumption to certify identities. A later policy may extract provably isolated pairs after validation.

For each ambiguous component report sent/received counts and optionally a maximum possible matching count as a bound, not a measured delivery count. A one-to-one accepted match is conditional on the observed data and configured window; missing observations can still conceal ambiguity.

```text
for observation in timestamp_ordered_stream:
    count observation bytes at its own point and timestamp
    if identity incomplete: record uncorrelatable outcome; continue
    add observation to pending identity state
    connect to compatible opposite-role observations within W
    finalize components whose latest possible extension is behind watermark
at EOF:
    finalize remaining components using actual available coverage
for finalized component:
    if isolated compatible pair: emit matched outcome
    elif candidate edges exist: emit ambiguous outcomes
    else: emit unmatched or boundary-indeterminate outcome
```

Implementation need not materialize every edge: use ordered timestamps and interval connectivity, or a bounded graph with explicit overflow handling. Dense repeated identities can keep a component open for the entire capture. Cap component size and pending memory; quarantine overflowing identities conservatively until a safe gap or EOF, count affected observations and disclose reduced coverage. Never silently evict candidates and label them lost. Exact limits require benchmarking.

### 7.3 Outcomes and diagnostics

Each classified observation receives exactly one primary outcome: matched, eligible unmatched, boundary-indeterminate, ambiguous, or uncorrelatable. Sent and received counts reconcile independently. Duplicate suspicion, late arrival, timestamp anomaly, reordering and outside-measurement membership are secondary flags, not additional primary counts. Unmatched received observations are not automatically duplicates; they may be capture drops or late arrivals. Repeated identical sent packets are not automatically TCP retransmissions. Distinguish confirmed evidence from suspicion.

Late-arrival diagnostics may use bounded expired-identity summaries; repeated identities make attribution uncertain. No retrospective reassignment without a defined second-pass policy. Recommend rerunning with a larger window if late arrivals are suspected. Loss means no observed delivery within W, conditional on capture fidelity.

## 8. Flow discovery and selection (FL-01–07)

Directional TCP/UDP keys are (source IP, destination IP, protocol, source port, destination port). ICMP echo uses type/code and identifier, with sequence used for packet identity rather than flow grouping. Pair echo requests/replies into conversations when appropriate; other ICMP uses type/code with optional separately decoded quoted-packet metadata. Unknown IPv4 protocols use endpoint pair and protocol number. ESP or other protocol-specific grouping is a future extension. A flow is not necessarily a session.

Assign stable numeric IDs by sorting canonical keys after discovery, remapping internal IDs for exports. Include canonical keys in reports so IDs are not mistaken for cross-capture identifiers. Flow filters select reporting scopes after classification and correlation; avoid filtering away potential fragment association or matching evidence. Aggregate directions independently; a combined view sums counts/bytes and pools valid samples, never averages percentages or percentiles.

## 9. Measurement intervals and time bases (CAP, MET)

Use capture-wide correlation, then select sent cohorts by s in [start,end). A valid delivery after end still contributes to cohort delivery and latency. Offered and delivered throughput instead use each observation's own timestamp within the interval, including unmatched observations. Report both bases clearly. Use common duration for all selected flows, including idle periods. Partial buckets use their actual overlap duration.

For unmatched sent observations require capture coverage through s+W before declaring eligible unmatched; for unmatched received require coverage back through r-W. Default conservative coverage uses first/last valid capture record timestamps (including unrelated traffic), not first/last selected flow. Sparse traffic and capture interruptions mean coverage is not proof of continuous recording. Matched pairs near boundaries may have hidden competing observations outside the capture; disclose boundary risk and exclude from definitive latency if ambiguity is evident. Explicit intervals outside known coverage must be rejected or clipped only with explicit user approval.

## 10. Metrics engine (MET-01–10)

Maintain observation counters and outcome counters separately. For each direction/flow, eligible sent denominator = accepted matched sent + eligible unmatched sent; observed loss = eligible unmatched sent / denominator. Exclude ambiguous, uncorrelatable and boundary-indeterminate observations and disclose counts and coverage fraction. No denominator means null. Latency = r-s for accepted matches; retain exact samples for min/max/mean/median/std/P95/P99 and optional P99.9. Proposed population standard deviation and linear percentile interpolation require METRICS.md confirmation.

Proposed jitter metric: mean absolute difference between consecutive matched transit delays in sent-time order within a directional flow, with missing-packet gaps disclosed. Do not mix unrelated flows into a fictitious sequence; aggregate sums and counts of within-flow differences. Report arrival gaps, source gaps and loss bursts separately. Ambiguous or indeterminate observations break confirmed loss runs. Reordering uses received order relative to sent order among accepted matches in the same flow; tie policy to be finalized. Exact definitions belong in METRICS.md.

L2 uses captured Ethernet bytes (including tags/FCS only if present); L3 uses validated IPv4 total length for complete records; L4 uses validated transport payload length (initial TCP/UDP, ICMP only if a documented definition is adopted). Count retransmissions as traffic. Unknown lengths are null with known-byte subtotal and coverage count, not zero. Rates = bytes*8/duration in decimal bps. Report average, peak bucket rate and time series at each point. Do not label capture throughput as physical wire utilization or goodput.

## 11. Data models and resource management (PERF)

| Model | Core fields |
|---|---|
| CaptureRecord | index, timestamp_ns, caplen, wirelen, interface, link type, transient bytes |
| Observation | index, timestamp_ns, direction, role, flow key/id, fingerprint, length fields, validity flags |
| CorrelationOutcome | primary status, sent/received references, delay_ns if matched, diagnostic flags |
| FlowAccumulator | counts, byte totals, sample arrays, sparse time buckets, sequence statistics |
| AnalysisResult | schema version, capture/interval metadata, flow registry, accumulators, diagnostics, configuration |

Use immutable typed records at boundaries; compact arrays or slotted records internally. Release raw packet bytes after decoding and hashing. Keep pending observations only as required by correlation and fragment windows. Store latency as int64 nanoseconds in compact arrays; use NumPy if benchmarks justify it. Avoid per-packet Python dictionaries for long-lived state. Sequence statistics require sent-time ordering: buffer finalized outcomes or sort compact (sent index, delay, outcome) arrays before reduction. Use sparse buckets keyed by flow and interval index, not a dense flow-by-time matrix.

Resource use scales with packet rate × W, flow cardinality, bucket count and retained samples, not just file size. A 1 GB small-frame capture may contain many millions of records. Benchmark before promising limits. Configure pending-state and retained-sample budgets; if exceeded, use an explicitly managed local temporary binary spool/memory map or fail clearly rather than silently approximate exact metrics. No persistent database initially. Temporary files may contain sensitive metadata; clean up on normal completion and document crash cleanup. Track peak RSS, throughput, elapsed time and diagnostic counts on 100 MB and 1 GB fixtures; 5 GB is stretch scope.

## 12. Reporting architecture (REP)

Use a canonical versioned result schema; renderers consume the same counts and samples. Proposed dependencies: Jinja2 with autoescaping, Plotly embedded locally, Rich optional for terminal, NumPy optional for statistics, pytest for tests. Verify existing dependencies before adding any. HTML must work from file:// without network requests or server. Bundle JS once, escape embedded JSON safely (including script-closing sequences), and avoid rendering untrusted metadata as HTML. No raw packet payloads in reports.

| Output | Contents |
|---|---|
| report.html | Interactive direction/flow/layer selection, counts, warnings, time series, latency distribution |
| summary.json | Versioned canonical summaries and metric availability |
| flows.csv | Directional keys, counts, rates and latency summaries |
| timeseries.csv | Scope, bucket bounds, duration, point-specific bytes/rates, cohort loss and latency |
| latency_distribution.csv | Histogram bin edges and counts with units |
| diagnostics.json | Counts, severity, bounded examples and limitations |
| manifest.json | Input SHA-256, tool version/commit if available, effective configuration, run metadata |

Use null for undefined JSON values, blank CSV cells with availability columns, UTF-8 and documented units. Protect spreadsheet consumers against formula injection from metadata. Write to temporary output paths then publish completed files; manifest indicates completion. Hash input while reading if feasible, otherwise separate streaming pass; detect input changes during analysis.

HTML supports zoom, hover and selecting individual or multiple flows. Additive counts and bucket sums can be combined exactly in browser. Exact arbitrary-selection percentiles require pooled samples; do not average flow percentiles. Proposed initial approach: precompute exact all-flow, per-direction, individual-flow and CLI-selected summaries; for arbitrary browser combinations provide exact additive metrics and either explicitly approximate histogram-based percentiles or mark exact percentiles unavailable and offer CLI regeneration. This is a design tradeoff requiring review. Bound chart points and disclose downsampling; exports retain underlying bucket resolution. Benchmark HTML size and responsiveness before setting limits.

## 13. Diagnostics and failure policy (IN, COR, CAP, REP)

Use structured codes, severity, counts and bounded examples (record indices, timestamps, no payload). Include malformed/truncated records, unclassified endpoint packets, unsupported transformations, fragment ambiguity, repeated identities, negative timestamp candidates, late-arrival suspicion, resource overflow, capture coverage and missing drop statistics. Distinguish unknown capture-drop status from zero drops. A single SPAN destination can drop or reorder mirrored frames; virtualization and timestamp placement affect measured latency. Baseline P0 validates the observation path but does not prove fidelity at every offered load.

Fatal errors include invalid configuration, unreadable input and unsupported capture format. Recoverable record issues may allow analysis with warnings and reduced coverage. Mark affected metrics unreliable or unavailable when assumptions fail; do not hide serious warnings in a debug log. Keep logging separate from machine-readable output.

## 14. Future multi-profile architecture (IMP-05, CAP-05)

Represent measurement intervals as named immutable objects with start/end and optional profile metadata. Initial release uses one interval. Future event logs use absolute UTC timestamps, event type, profile revision and explicit directional settings; validate ordering and clock alignment. Correlate across the entire capture before assigning sent cohorts to intervals. Mark packets crossing transitions and distinguish steady-state from transition windows. Arrival-time throughput remains attributed to actual arrival interval. P5 recovery analysis needs independently recorded event times and a defined recovery criterion. Do not infer profile transitions solely from observed delay.

## 15. Verification and migration

| Stage | Deliverable | Requirement coverage |
|---|---|---|
| 1 | Audit baseline, record current CLI and behavior | PERF-07 |
| 2 | Independent synthetic fixtures and regression tests | T01–T14 |
| 3 | Reader, decoder, classifier and identity | IN, COR-01–03, COR-09 |
| 4 | Correlation, boundaries and diagnostics | COR-04–08, CAP |
| 5 | Flow and metrics engine | FL, MET, IMP |
| 6 | CLI, exports and offline HTML | REP |
| 7 | Benchmark and lab validation | PERF, T13–T14 |

Tests must precede substantive code changes. Include isolated pairs, equal-count loss, repeated identities with overlapping windows, long ambiguity chains, out-of-order records, truncation, fragments, unknown protocols, capture boundaries, partial buckets, unequal flow sizes and offline HTML. Use independently calculated expected values; do not derive fixture truth from the analyzer. Test resource exhaustion and verify accounting invariants. Preserve legacy behavior only where it is correct; document intentional changes. Real lab validation is mandatory before relying on measurements.

## 16. Decisions requiring review or verification

- Conservative ambiguity policy may exclude substantial traffic when identical packets repeat rapidly; quantify with real captures before relaxing it.
- Ten-second window and timestamp reorder tolerance require queue/capture validation; neither is a guarantee of maximum delay.
- PacketStorm rate accounting, jitter distribution and P5 interruption semantics remain unverified.
- PCAPNG reader metadata fidelity, existing CLI, package layout and dependencies require source audit.
- Arbitrary browser-selection exact percentile tradeoff and resource budgets require approval and benchmarking.
- Final jitter, percentile, reordering and fragment metric conventions belong in METRICS.md.
- Numeric runtime, memory and HTML size acceptance limits remain open.

No repository access, code execution against the analyzer or lab validation was performed for this design. The requirements checkpoint is based on the user's successful Git push output. Next: review this document, finalize METRICS.md and TEST_PLAN.md, then audit and implement against the approved specifications.
