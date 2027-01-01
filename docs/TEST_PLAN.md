# Traffic Analyzer — Verification and Test Plan

**Version:** 0.1.0 — Draft for review  
**Date:** 2027-01-01  
**Branch:** `refactor/analysis-correctness`  
**Original code baseline:** `f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a`  
**Requirements / design / metrics checkpoints:** `12eb359` / `779e313` / `c6f5c6f`  
**References:** [REQUIREMENTS.md](REQUIREMENTS.md), [DESIGN.md](DESIGN.md), [METRICS.md](METRICS.md)

## 1. Purpose and release scope

Verify the initial single-profile IPv4 analyzer using independent test oracles. Establish correctness before substantive refactoring; benchmark representative captures and validate actual lab observations before relying on results. This plan verifies software measurements, not medical device safety, clinical suitability or application acceptance. Future multi-profile automation, goodput and physical wire utilization are outside initial acceptance.

The approved documents define target behavior. This plan does not assert that the current source implements it. Where a SHOULD capability is deferred, record rationale and impact; all MUST requirements need passing evidence before initial release. Resolve specification conflicts explicitly rather than modifying expected results to make tests pass.

## 2. Test architecture and independence

Use pytest under uv. Proposed layers: pure unit tests for configuration, decoding, fingerprints, graph matching and metrics; integration tests using binary captures; end-to-end CLI/report tests; separately marked performance and lab tests. Optional Hypothesis for property tests, Scapy or tshark for independent decoding, and psutil for process RSS measurement. Audit existing dependencies and Python support before adding packages. No network access required for normal tests.

The fixture generator must not import production correlation, classification, fingerprint or metric functions. Construct packets from explicit scenario records, with a separate packet writer (Scapy, dpkt or minimal struct-based writer). Independently inspect representative bytes with tshark or a second decoder; sharing dpkt for serialization alone is acceptable but not sufficient as independent decoding evidence. Do not encode hidden transmission IDs into packet bytes unless the scenario deliberately requires distinct payloads. A ground-truth ID belongs in the manifest, not the capture.

Maintain two distinct oracles: physical synthetic truth (which transmissions were delivered) and expected observable outcomes under the conservative matcher. A generator may know the true pairing while the analyzer must correctly report ambiguity. Never require it to recover unknowable truth. Hand-calculate small examples and check larger fixtures with a separate reference implementation (e.g., brute-force candidate graph and simple sorted-list statistics). No production imports in that oracle.

Proposed layout:

```text
 tests/
   unit/
   integration/
   e2e/
   property/
   fixtures/          # small reviewed captures and manifests
   support/           # independent scenario builder and oracle
   performance/
   lab/               # procedures; no sensitive captures in Git
```

Generate large captures on demand into an ignored directory. Pin test dependencies in uv.lock; record generator version, seed, capture hash and expected-results schema. Keep fixed seeds for regression; record any randomized failing seed and shrink to a minimal fixture.

## 3. Fixture contract and notation

Use dummy endpoint IPs 192.168.1.10 and 192.168.1.20, and the four dummy MACs from the existing .env.example (verify before implementation). A→B sent uses A_PORT1→B_PORT1; received A_PORT2→B_PORT2. B→A sent uses B_PORT2→A_PORT2; received B_PORT1→A_PORT1. Default sent TTL 64 and received TTL 62, with valid recalculated IPv4 header checksum. Payload and transport header unchanged unless testing transformation. Default Ethernet is untagged without FCS; use 100-byte UDP payloads for length tests to avoid minimum-frame padding ambiguity.

Use fixed UTC epoch plus integer offsets; default fixture precision microseconds. Specify capture coverage with unrelated valid marker records at both ends, excluded from endpoint metrics. Unless stated otherwise use coverage [0,30] s, interval [1,15) s and W=10 s. For compact timing examples explicitly override W and interval. Ensure no unintended candidate edges from reused payloads or IDs. Serialize in timestamp order unless testing disorder. Distinguish capture record index from actual transmit order.

Manifest fields: scenario ID/version, seed, format/link type/resolution, capture SHA-256, endpoint configuration, coverage markers, interval, W, reorder tolerance, resource limits, profile metadata, transmission ID, flow, sent timestamp, delivery timestamps (including duplicates), observation point, expected frame/IP/payload lengths, transformations, capture omissions, expected primary outcomes per observation, secondary diagnostics, expected metric values and statuses. Ground truth may be stored separately from observable expectations. Never expose fixture truth to analyzer inputs.

Notation: S/R are sent/received observations; M matched, U eligible unmatched, B boundary-indeterminate, A ambiguous, X uncorrelatable. E=M+U for sent cohort. Times below are offsets; all packets distinct unless explicitly identical. Expected counts are exact; numeric tolerances follow METRICS.md (relative and absolute 1e-9 in stated units for small fixtures), with timestamp precision respected. Null means unavailable, not zero.

## 4. Configuration, decoding and classification (T01, T07, T11)

| Case | Construction | Acceptance |
|---|---|---|
| CFG-01 | Six valid environment values; mixed-case MACs | Correct normalized mapping, no secret leakage |
| CFG-02 | Missing/malformed IP or MAC, identical endpoints, ambiguous mapping | Reject invalid configuration before analysis; useful error |
| CFG-03 | Invalid W, bucket width, interval or filter; conflicting options | Reject or resolve per documented precedence; no silent fallback |
| DEC-01 | Classic PCAP little/big endian, micro/nanosecond variants | Correct timestamps and lengths; no float epoch precision loss |
| DEC-02 | PCAPNG with supported Ethernet interfaces and differing resolutions | Correct metadata and timestamp normalization, or explicit unsupported status |
| DEC-03 | IPv4 options, VLAN and stacked tags | Correct IP offset, lengths and point classification |
| DEC-04 | IPv6, ARP, unrelated IPv4, unsupported link type | Exclude out-of-scope traffic; reject unsupported link type explicitly |
| DEC-05 | Truncated Ethernet/IP/UDP/TCP, invalid IHL/total length/data offset/UDP length | No fabricated bytes or identity; relevant failures separately counted |
| DEC-06 | Corrupt file header, truncated record body, empty capture | Fatal or partial status as appropriate; no normal completed report after fatal error |
| CLS-01 | One pair each direction plus unrelated and wrong-MAC endpoint packet | Four correctly classified observations, two matches, unrelated and relevant-unclassifiable counts separate |
| CLS-02 | Correct MACs but wrong IP direction; changed TTL; VLAN differences | Wrong direction not classified; TTL/VLAN not identity constraints |
| CLS-03 | Unknown protocol number (e.g. 253) | Valid IPv4 flow and L2/L3; L4 unavailable |

Test capture-drop metadata present and absent; absence is unknown, not zero. Verify checksum differences caused by routing do not break identity. Do not reject a packet solely because of an unvalidated checksum-offload artifact; record limitations. Verify malformed relevant records cannot silently become eligible losses.

## 5. Fingerprints, fragments and correlation (T02–T07)

| Case | Construction | Expected observable outcome |
|---|---|---|
| COR-T01 | S=2 s, R=2.025 s; MAC/TTL/checksum differ | M=1 each role, delay 25 ms |
| COR-T02 | Three sends; two deliveries; one unrelated received identity; sufficient guards | Sent M=2,U=1; received M=2,U=1; loss 33.333333%; equal point counts do not imply zero loss |
| COR-T03 | Same five-tuple and IP ID=0, different UDP payloads, reverse arrival order | Distinct fingerprints, correct pairs and reorder diagnostic |
| COR-T04 | IDs 65534,65535,0,1, then reuse 0 with different payload | Correct matches, no ID-wrap collision |
| COR-T05 | Identical bytes, S=2,2.1,2.2; R=2.16,2.26 | One ambiguous component; sent A=3, received A=2; no latency or loss estimate for component |
| COR-T06 | Identical bytes, S=2,14; R=2.1,14.1 | Two isolated pairs with W=10; no ambiguity |
| COR-T07 | One send, two identical receives inside W | All three ambiguous; duplicate suspicion, not confirmed duplication rate |
| COR-T08 | Two identical sends, one receive; TCP retransmission scenario | Ambiguous; no inferred unique goodput or arbitrary pairing |
| COR-T09 | S=2, R=12, W=10; separate case R=12.000001 | Exact W inclusive; second case no accepted match, eligible U with guards, optional late suspicion |
| COR-T10 | R=2, S=2.001, same fingerprint | No negative or clamped delay; anomaly and affected metrics quarantined/invalid as specified |
| COR-T11 | Records arrive out of timestamp order within configured tolerance | Same results as sorted reference; beyond tolerance diagnose and invalidate affected results or require rerun |
| COR-T12 | Dense identical observations with deliberately tiny state cap | Overflow explicit; no silent eviction as loss; reconcile all outcomes |
| COR-T13 | S=2,2.2; R=2.1,2.3, identical bytes | Ambiguous despite unique maximum-cardinality matching; no FIFO assumption |
| COR-T14 | Same IP ID/length but different TCP seq/ack/flags or ICMP sequence | Distinct fingerprints; correct protocol grouping |
| COR-T15 | Changed payload, IP ID or transport checksum in transit | Strict identity does not match; transformation warning where detectable; no weak fallback |
| FRG-01 | First and noninitial fragments unchanged at both points | Independent fragment pairs, correct L2/L3, L4 unavailable |
| FRG-02 | Noninitial fragment precedes first fragment | Bounded association when unique; never parse noninitial bytes as ports |
| FRG-03 | Conflicting first fragments, reused ID, overlap or missing first fragment | Unresolved association visible; no invented transport flow |
| FRG-04 | Datagram fragmented between observation points | No fabricated one-to-one match; transformation limitation and affected loss warning/exclusion where identifiable |

For COR-T13 candidate edges are S1→R1,R2 and S2→R2; the policy deliberately refuses even this uniquely maximum-cardinality assignment. Test delayed component closure: an apparently isolated pair must not finalize before a later plausible competing observation can arrive. Test dense components that span multiple windows; bounded W alone does not bound component lifetime. Use an independent graph traversal oracle for small randomized sets and compare outcomes after watermark closure and EOF. Test overflow recovery after a safe gap. Capture-wide matched sent and received totals must reconcile.

## 6. Measurement boundaries (T06)

| Case | Setup | Expected |
|---|---|---|
| CAP-T01 | I=[1,2), S=1.9,R=2.1 | Cohort M=1, latency 200 ms; delivered point-local bytes zero |
| CAP-T02 | I=[1,2), S=0.9,R=1.1 | No cohort send; received bytes inside I; no cohort latency |
| CAP-T03 | Coverage ends 10 s; S=9, W=10, no R | B=1, E=0, loss null |
| CAP-T04 | Coverage begins 0; R=1, W=10, no S | Received B=1; not duplicate |
| CAP-T05 | S=2, no R, coverage through 12 s, W=10 | U=1, loss 100%; inclusive coverage boundary |
| CAP-T06 | S exactly at a or b; R exactly on bucket edge | Include a, exclude b; internal edge enters next bucket |
| CAP-T07 | One capture timestamp only; no verified duration | Default rates unavailable |
| CAP-T08 | Requested interval outside coverage | Reject or explicitly mark incomplete; no artificial idle padding |
| CAP-T09 | No relevant packets but valid marker coverage | Counts zero, supported rates zero, loss/latency/jitter null |

Test that unrelated valid records establish conservative capture bounds and that hidden observations outside coverage remain a disclosed limitation even for accepted pairs. Correlation must be independent of interval selection. Test default exclusive end includes final record by one native tick without claiming additional capture coverage.

## 7. Flow discovery and aggregation (T07–T08)

Create at least two UDP flows in each direction, a TCP conversation, ICMP echo request/reply and unknown protocol traffic. Verify directional five-tuples, protocol-appropriate ICMP keys and fallback protocol-number grouping, reverse conversation association where meaningful, stable capture-specific IDs, no invented application sessions. Test protocol/port/direction filters and invalid IDs. Selected flow unions must deduplicate overlapping selections; selecting all must reproduce aggregate results. Test unresolved fragment flow visibility. Verify selection does not change matching outcomes or the common measurement duration.

| Case | Independent expected result |
|---|---|
| FL-T01 | Flows with M/U=90/10,9/1,1/9: pooled loss 20/120=16.6666667%, not 36.6666667% |
| FL-T02 | Delays [10,20,30] and [100] ms: pooled mean 40, median 25, P95 89.5, population std sqrt(1250)=35.3553391 ms |
| FL-T03 | Flow A delays [10,20,40], B [100,140]: jitter (10+20+40)/3=23.3333333 ms, no cross-flow difference |
| FL-T04 | Select A twice and B once: counts equal union A+B |
| FL-T05 | Supported and unsupported L4 flows combined: full L4 total/rate null, known subtotal retained |

## 8. Statistical and byte-accounting oracles (T02, T03, T08, T09)

Test pure metrics separately from packet construction, then repeat representative cases end-to-end. All numeric examples use decimal Mbps and milliseconds.

| Case | Input | Expected |
|---|---|---|
| MET-T01 | M=940,U=20,B=10,A=25,X=5 | E=960,N=1000, loss 2.0833333%, delivery 97.9166667%, coverage 96%, excluded 40 |
| MET-T02 | All 10 sends ambiguous | E=0, loss/delivery null, coverage 0% |
| MET-T03 | No sends | Loss/delivery/coverage null |
| MET-T04 | Delays [10,20,30,40,50] | Mean/median 30, min 10,max 50,std sqrt(200),P95 48,P99 49.6,P99.9 49.96 |
| MET-T05 | One matched delay 0 | All latency statistics zero; jitter null |
| MET-T06 | Delays [20,35,25,40] | Jitter 40/3 ms; 3 differences |
| MET-T07 | Matched delays 20,40 separated by one U | Jitter 20 ms; one gap-spanning difference disclosed |
| MET-T08 | M,U,U,M,U,A,U,U,M | Runs [2,1,2], max 2, two censored runs, loss 5/8=62.5% |
| MET-T09 | Sent A,B,C,D; arrival A,C,D,B | Reordered count 1, rate 25%; no inversion overcount |
| MET-T10 | Equal sent timestamps or equal arrival timestamps | No ordering inference from ties; disclose ties |
| MET-T11 | Source times [1,2,3,4], arrivals [1.1,4.1] | Source gaps [1,1,1], arrival gap 3 s; not proof of outage |
| MET-T12 | All 10 eligible unmatched | Loss 100%, delivery 0%, latency null, longest observed run 10 censored |

Throughput fixture: I=[1,2), 1000 distinct untagged UDP sends, 900 receives inside I, 50 receives after I but within W, 50 U with sufficient guard. Use 100-byte payload, IPv4 header 20, UDP header 8, Ethernet header 14. Place timestamps so counts match precisely. Expected offered L2/L3/L4 bytes 142000/128000/100000; Mbps 1.136/1.024/0.800. Delivered bytes 127800/115200/90000; Mbps 1.0224/0.9216/0.720. Cohort M=950,U=50, loss 5%, not 10%. Repeat with ambiguous fingerprints to verify rates unchanged while correlation coverage changes.

Additional byte fixtures: VLAN tag adds 4 captured L2 bytes only; IPv4 options add header bytes to L3 and L2 but not L4; TCP options affect TCP data offset; ACK-only and empty UDP have valid zero L4 payload; Ethernet padding and captured FCS affect L2 only; truncated frame counts caplen but incomplete L3/L4 totals are null with known subtotal; fragmented/unknown protocol L4 unavailable. Verify independent received/sent byte counts and that repeated observations are not silently deduplicated.

Bucket fixture: I=[0,2.5) s, H=1 s, known L3 bytes [1000,2000,1000]. Rates [8000,16000,16000] bps; average 12800, peak 16000; report peak duration and deterministic tie policy. Test 100 ms buckets, empty buckets, partial last bucket, unavailable rates with incomplete lengths, and sent-cohort versus point-local timestamp assignment. Jitter differences belong to later sent bucket; predecessor may be outside bucket but inside interval. Test histogram edge inclusion, under/overflow and exact sample reconciliation.

## 9. Impairment scenarios (T10)

Generate reproducible traffic schedules, not an asserted replica of PacketStorm internals. For each direction use distinct packet identities, explicit delay sequence and loss schedule, and sufficient pre/post coverage. Use asymmetric offered loads below and above nominal rates. For rate-limited fixtures define a synthetic FIFO serializer at L3, explicit queue capacity and drop policy; record scheduled departure and arrival times in truth manifest. Do not assume PacketStorm uses this accounting or queue model.

| Profile | Added one-way delay | Current directional jitter amplitude | Directional loss | Uplink/downlink Mbps |
|---|---:|---:|---:|---|
| P0 | 0 ms | 0 | 0% | Unlimited |
| P1 | 25 ms | ±5 ms | 0.25% | 10/100 |
| P2 | 50 ms | ±15 ms | 0.5% | 5/50 |
| P3 | 200 ms | ±25 ms | 1% | 4/20 |
| P4 | 300 ms | ±50 ms | 2.5% | 1/5 |
| P5 | P1 or P2 plus transient overlay | Base profile | Base plus explicit transient schedule | Base profile |

Use e.g. 4000 eligible sends per direction for exact scheduled base losses of 10/20/40/100 in P1–P4 before any separate queue drops. Use deterministic bounded jitter values and explicit baseline transit delay; compute expected statistics from actual scheduled times, not configured amplitudes. Add a separate seeded stochastic scenario and compare realized counts, not nominal probabilities. Proposed full directional jitter remains unconfirmed; test alternate metadata revision without changing default assumptions.

P5 fixture: periodic events every 15 s with explicit 200–500 ms added latency spikes and subsecond delivery interruption; include a source-idle interval as negative control. Record exact event semantics (drop versus hold) in manifest. Check loss runs, source/arrival gaps, tail delays and time-series behavior. Do not require event-based recovery metrics in initial release. Include long queue delay beyond W to test late-arrival limitations. Run identical capture with deliberately incorrect profile metadata and with no metadata; all measured metrics and correlation outcomes must be identical. Only comparison labels/metadata may change.

## 10. Reporting and reproducibility (T12)

Run CLI from a clean temporary directory with explicit dummy configuration. Verify exit codes, actionable errors, flow listing/selection, default L3 and layer override. Compare canonical result with CSV/JSON and HTML summaries, counts, units, interval, sample sizes and warnings. Validate JSON null and no NaN/Infinity; CSV blank unavailable values plus status fields. Verify capture SHA-256 independently, effective nonsecret configuration, schema/version and run metadata. Repeat identical analysis and compare canonical metrics excluding volatile timestamps and paths.

Open HTML in a browser with networking disabled; exercise flow/direction/layer controls, zoom and hover, empty selections, unsupported metrics, overlapping selections and large report behavior. Check exact additive metrics against CLI; arbitrary selection percentiles must be exact, labeled approximate, or unavailable with CLI regeneration guidance. Check that visualization downsampling never changes canonical results. Test HTML escaping with hostile metadata strings; no executable injected markup, external requests or raw payload bytes. Search outputs/logs for synthetic payload and secret sentinels (including encoded representations where applicable). Report endpoint metadata sensitivity. Verify fatal processing errors cannot leave a misleading completed report. Document browser and version used.

## 11. Property tests and regression strategy

Generate small bounded observation sets and compare against the independent graph oracle. Assert outcome reconciliation per role; capture-wide matched equality; no observation reused; accepted delays in [0,W]; E<=N; defined loss+delivery=100%; nonnegative bytes; monotonic quantiles; bucket totals and weighted rates reconcile; selected disjoint flow unions reconcile; no cross-flow jitter or reorder comparison. Shift all timestamps and interval/coverage by a constant and verify unchanged metrics. Change MACs consistently or vary TTL/VLAN without changing identity; only L2 lengths/diagnostics may change. Permute records within supported reorder tolerance and compare canonical results (excluding record-index tie diagnostics). Do not assert invariance for unsupported timestamp disorder.

Audit baseline source and existing generator before naming confirmed regressions. Candidate regressions from preliminary review: absolute count-difference loss, incorrect dpkt payload extraction, rate time-unit errors, matched-only byte counts, added fixed header bytes, repeated ID FIFO pairing, negative delay clamping, and unpaired generator observations. Reproduce each on baseline where applicable, retain a minimal fixture, record actual versus expected and fix only verified defects. A failing target-behavior test is not evidence of a baseline defect if it tests a newly introduced feature. Preserve useful existing CLI behavior where compatible with approved requirements.

## 12. Performance benchmarks (T13)

Generate classic PCAPs of approximately 100 MB, 500 MB and 1 GB (decimal bytes; record actual file size) for both small frames (e.g. 64–128 captured bytes) and large frames (e.g. 1400–1514 bytes). Use valid lengths and explicit padding. Include mixed flow counts, high packet rate, long-duration sparse traffic, dense repeated identities and near-W delay. Stretch 5 GB optional after initial validation. Large fixtures generated locally, not committed. Ensure sufficient disk space before generation.

Record CPU, RAM, OS, Python/uv versions, storage, commit, seed, record count, capture duration, flow count, W, bucket width, report mode, wall time, records/s, MB/s, peak process RSS, peak pending observations/components, overflow counts, retained sample count and report sizes. Measure analysis-only and full report generation separately. Use process RSS sampling or OS high-water mark; tracemalloc is supplementary, not total RSS. Run at least three repetitions where practical; record warm/cold cache conditions and median/range. Compare baseline where runnable and target implementation on same hardware. Proposed initial benchmark host is user's Windows workstation; record actual configuration rather than assuming resources.

Initial acceptance: complete representative 100 MB and 1 GB captures without crash or silent data loss; report runtime and peak memory, verify known results and any explicit resource-limit exclusions. No fixed runtime or RSS threshold approved yet. Set practical budgets after baseline measurements and review; do not claim performance acceptance merely from a small fixture. Stress tests must show explicit overflow handling rather than unbounded state growth. Verify multiple report views do not require repeated capture parsing where supported.

## 13. Actual lab validation (T14)

Use manually started/stopped combined captures from the Cisco SPAN destination on Security Onion 2.3.300. Confirm observation-point MAC/IP mapping, both directions, capture snaplen, link type, timestamp resolution, capture drop evidence and available switch/VM interface counters. Record UTC start/end, profile revision, actual directional delay/jitter/loss/rate settings, offered traffic characteristics and capture guard intervals (proposed at least W, longer for queues). Keep sensitive PCAPs local; do not commit payloads, endpoint identifiers or credentials. Use authorized test data and sanitized results.

Start with P0 and controlled traffic between test endpoints where feasible. Independently inspect selected frames using Wireshark/tshark: exact IP/MAC classification, IP ID behavior by endpoint/protocol, TTL changes, fragmentation, payload identity and timestamp differences. Choose a documented sample of unique pairs, unmatched observations and ambiguous groups across both directions and flows. Compare analyzer counts and delays to independent inspection. Use a controlled sequence-numbered UDP test stream or independent endpoint counters where feasible to distinguish actual loss from observation loss; note that endpoint counters may measure a different path. Assess timestamp fidelity and SPAN/VM drops; common clock does not prove zero capture bias.

Repeat P1–P4 and P5 overlay with representative medical equipment traffic. Verify PacketStorm rate accounting layer, queue behavior, jitter distribution/correlation and directional settings before quantitative comparisons. Test W sensitivity (e.g. 5,10,30 s, subject to actual queues) and report eligibility coverage, ambiguity and late-arrival suspicion. Compare against P0 with comparable traffic; do not force agreement with nominal impairment. Investigate discrepancies and document limitations. No clinical or automatic profile pass/fail thresholds are implied. Obtain user approval of practical measurement-quality criteria before relying on results in formal testing.

## 14. Traceability matrix

| Requirements | Acceptance group | Evidence |
|---|---|---|
| IN-01–08 | T01,T07,T11; CFG/DEC/CLS | Unit and binary fixture results, offline run |
| COR-01–09 | T01–07; COR/FRG/CAP | Per-observation oracle and diagnostics |
| FL-01–07 | T07,T08; FL | Flow keys, selection and pooled results |
| MET-01–09 | T02–T10; MET/FL/CAP | Hand-calculated and independent oracle values |
| IMP-01–04 | T10,T14 | Scenario truth, metadata independence, lab comparison |
| CAP-01–04 | T06,T11,T14 | Boundary fixtures and capture procedure evidence |
| REP-01–08 | T12 | Export reconciliation, offline browser and privacy checks |
| PERF-01–07 | T13 and architecture review | Benchmark logs, resource behavior, uv workflow |
| MET-10, IMP-05, CAP-05, REP-09 | Future | Not initial release gates |

Map individual requirement IDs to implemented test IDs in a machine-readable or maintained table during implementation. Record SHOULD deferrals (including PCAPNG or optional diagnostics if applicable) and stretch-target results separately. T01–T14 refer to the approved requirements acceptance groups, not existing test filenames.

## 15. Execution, evidence and release gates

Proposed commands after test suite and markers exist (not verified current entry points):

```powershell
uv sync --locked
uv run pytest -m "not performance and not lab"
uv run pytest -m performance
```

Add coverage and property-test commands after dependencies are approved. Register markers and document fixture generation commands. Keep default tests fast and offline; large benchmarks and manual lab tests opt-in. Run on Windows and optionally Linux CI. Record command, commit, environment, fixture hash, expected/actual result, status, logs and discrepancy disposition. Avoid arbitrary coverage percentage as a substitute for behavioral coverage.

Gate A: baseline audit and independent micro-fixtures reviewed; target tests established before substantial refactor. Gate B: parsing, classification, matching and metrics MUST cases pass, including ambiguity and boundaries. Gate C: flow selection and report consistency/privacy/offline tests pass. Gate D: representative performance runs complete and budgets reviewed. Gate E: lab validation completed, discrepancies resolved or limitations accepted explicitly. Gate F: documentation and reproducible execution reviewed, no unresolved correctness-critical defects, user approval before merging. A skipped or xfailed MUST case is not a pass. Record all failures, deferrals and deviations; no silent threshold relaxation.

## 16. Decisions and outstanding work

This plan proposes pytest, independent manifests and graph oracle, fixed-seed scenarios, optional external decoders, three benchmark repetitions and staged release gates. Exact package layout, dependencies, resource caps, runtime budgets and lab measurement-quality thresholds remain subject to baseline audit and review. No tests have been implemented or executed in preparing this document. The remote branch and existing application source have not been independently verified. The next document is ROADMAP.md, followed by baseline audit and implementation of the independent fixture/test infrastructure.
