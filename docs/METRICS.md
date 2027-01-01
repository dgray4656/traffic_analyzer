# Traffic Analyzer — Measurement and Statistical Specification

**Version:** 0.1.0 — Draft for review  
**Date:** 2027-01-01  
**Branch:** `refactor/analysis-correctness`  
**Original code baseline:** `f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a`  
**Requirements checkpoint:** `12eb359`  
**Design checkpoint:** `779e313`  
**References:** [REQUIREMENTS.md](REQUIREMENTS.md), [DESIGN.md](DESIGN.md)

## 1. Purpose and conventions

This document defines the proposed mathematical contract for MET-01–10, FL-07, CAP-02–04, COR-04–09 and IMP-03–05. It specifies target behavior, not verified behavior of the existing analyzer. Examples are synthetic and are intended as independent test oracles. The initial scope is IPv4 traffic observed at two points in a combined capture. Results characterize observed network transit, not clinical safety or application acceptance.

Use integer nanoseconds internally, retaining original capture timestamp resolution. Convert differences to milliseconds by dividing by 1,000,000. Use decimal rates: 1 Mbps = 1,000,000 bits/s. Keep full precision until presentation. Percentages are 100 times fractions. JSON undefined values are null, CSV undefined cells are blank with availability/status fields, and HTML/CLI show N/A with a reason. Never replace missing measurements with zero. Reject nonfinite numeric exports.

## 2. Scope, direction and time bases

A is the bedside device; B is the Linux VM. Uplink A→B is sent at point 1 and received at point 2; downlink B→A is sent at point 2 and received at point 1. Classification follows DESIGN.md, including both IP and MAC pairs. A directional flow is the atomic aggregation unit; selected scopes are unions of distinct directional flows. Unresolved fragment flows remain visible.

Let the measurement interval be I = [a,b), with b > a and duration T = (b-a)/1e9 seconds. Correlate across the whole capture before selecting I. Distinguish three bases:

| Basis | Inclusion rule | Uses |
|---|---|---|
| Sent cohort | a <= sent timestamp < b | Delivery, loss, latency, jitter, loss bursts, reordering |
| Point-local observations | a <= observation timestamp < b | Offered/delivered counts, bytes, throughput, arrival/source gaps |
| Capture-wide | All classified observations | Integrity and correlation diagnostics |

A packet sent inside I and matched after b contributes to cohort delivery and latency, but not delivered throughput inside I. A packet sent before a and received inside I contributes to delivered throughput, not cohort latency. Label these bases in every export. Do not subtract point-local counts to infer cohort loss.

Default I uses available capture coverage; for discrete timestamps include the final record by using an exclusive end one native timestamp tick after it. This does not establish recording coverage beyond the last observed timestamp. For mixed resolutions use a documented common representable tick. Explicit intervals outside known coverage are rejected or reported as incomplete, never silently padded with idle time. A single timestamp does not establish a meaningful default rate interval; require explicit verified duration or report rates unavailable. Use all valid capture records, not just endpoint traffic, for conservative coverage bounds.

## 3. Packet accounting and correlation

Use the strict composite fingerprint and conservative component policy in DESIGN.md. IP ID is useful but not unique. Candidate edges require matching identity and 0 <= r-s <= W, with W the configured correlation window (proposed default 10 s). Accept isolated one-to-one components after closure. No FIFO, nearest-delay or expected-profile inference. Multiple plausible edges remain ambiguous; resource overflow is explicitly uncorrelatable or ambiguous, never silently lost.

For each point-local scope report the following mutually exclusive primary observation outcomes separately for sent and received roles:

| Symbol | Outcome | Definition |
|---|---|---|
| M | Matched | Member of an accepted pair |
| U | Eligible unmatched | No accepted or plausible candidate and sufficient coverage |
| B | Boundary-indeterminate | Unmatched with insufficient coverage |
| A | Ambiguous | Candidate component with unresolved identities |
| X | Uncorrelatable | Missing identity, invalid data or quarantined processing state |

N = M + U + B + A + X independently at each role. Capture-wide matched sent and received counts must be equal. Point-local matched counts need not be equal. Secondary flags (late arrival, duplicate suspicion, timestamp anomaly, etc.) may overlap and must not be added to primary totals. Report excluded unrelated, malformed and relevant unclassifiable records separately; they cannot silently enter denominators.

For an unmatched sent observation at s, require known coverage through s+W; for unmatched received at r require coverage back through r-W. A valid observed match may be accepted near boundaries, conditional on available observations. Record the possibility of hidden competing observations outside coverage. Coverage bounds do not prove capture continuity. If capture corruption, timestamp disorder or transformation invalidates a cohort, mark affected metrics invalid or partial. A plausible negative-time pair is a diagnostic, not a latency sample; quarantine affected observations when identifiable rather than treating timestamp failure as confirmed loss.

## 4. Observed loss and delivery (MET-01–02)

Use sent-cohort counts M_s, U_s, B_s, A_s, X_s. Define:

- N_s = M_s + U_s + B_s + A_s + X_s.
- E = M_s + U_s (eligible sent observations).
- Observed loss percent = 100 * U_s / E.
- Observed delivery percent = 100 * M_s / E.
- Eligibility coverage percent = 100 * E / N_s.
- Excluded count = B_s + A_s + X_s.

If E = 0, loss and delivery are unavailable. If N_s = 0, eligibility coverage is unavailable. If E > 0 and U_s = 0, observed loss is zero for eligible observations only. Always display E, N_s and excluded counts beside loss. This is a conditional estimate, not necessarily representative of excluded traffic. Never compute loss as abs(sent-received)/sent. Never infer loss from byte-count differences.

Example: 1,000 sent, 940 matched, 20 eligible unmatched, 10 boundary-indeterminate, 25 ambiguous, 5 uncorrelatable. E = 960; observed loss = 2.083333%; delivery = 97.916667%; coverage = 96%; excluded = 40. The denominator is not 1,000. If all 40 excluded observations were unresolved, the possible fraction of unmatched sent observations across the entire cohort would range from 2% to 6% under fixed observed M/U classifications. This is an optional accounting sensitivity range, not a confidence interval or a bound on actual network loss.

For ambiguous components optionally report maximum bipartite matching cardinality as an upper bound on one-to-one deliveries represented by the observations. Do not use that maximum as measured delivery or assume simultaneous loss and duplication cannot occur. Late-arrival suspicion does not retrospectively change primary outcomes; recommend a larger W and rerun. Loss means no observed delivery within W, conditional on capture and correlation fidelity. SPAN/capture drops and transformations can mimic loss.

## 5. One-way transit latency (MET-03–04)

For every accepted pair in the sent cohort, d_i = (r_i-s_i)/1e6 ms. Use only accepted matches; no interpolation for lost or ambiguous packets. Zero is valid at capture resolution. Negative differences are not accepted or clamped. Report sample count n, minimum, maximum, arithmetic mean, median, population standard deviation and P95/P99; P99.9 recommended.

Mean = sum(d_i)/n. Population variance = sum((d_i-mean)^2)/n; standard deviation is its square root. Use numerically stable accumulation (e.g., Welford/mergeable moments). Population convention describes the observed sample, not an inferred population. For n=1, std=0; for n=0 all latency statistics are unavailable.

Percentile convention: sort x[0..n-1]; h=(n-1)*p, j=floor(h), k=ceil(h), Q(p)=x[j]+(h-j)*(x[k]-x[j]), where p is in [0,1]. This is linear interpolation (NumPy method='linear'). Median=Q(0.5). Report exact percentiles from pooled retained samples unless explicitly labeled approximate. Interpolated values need not be observed values. Show sample counts and warn that upper tails are poorly resolved when n*(1-p)<1 (proposed heuristic, not a confidence statement).

Worked example: delays [10,20,30,40,50] ms. n=5, min=10, max=50, mean=30, median=30, population std=sqrt(200)=14.1421356 ms, P95=48, P99=49.6, P99.9=49.96 ms. These are not RTTs. Adding directional means is at most a descriptive round-trip proxy, not a measured request/response RTT. ICMP echo RTT is a separate future metric.

## 6. Delay variation (jitter) (MET-05)

Primary jitter statistic: mean absolute consecutive matched transit-delay difference, in sent-time order within each directional flow and selected interval. Sort by (sent timestamp, capture record index); index breaks ties deterministically, not as proof of physical ordering. For n_f matched delays in flow f, define v_i=abs(d_i-d_(i-1)) for i=2..n_f. J_f=sum(v_i)/(n_f-1) if n_f>=2, else unavailable. Never connect unrelated flows or directions. Aggregate J=sum_f sum(v_i)/sum_f max(n_f-1,0). Report number of differences and optionally their median, P95 and maximum.

Consecutive matched samples may span missing, ambiguous or uncorrelatable sent observations. Count such gap-spanning differences separately and disclose their inclusion; optionally report a contiguous-only statistic with its own denominator. Do not bridge separate measurement intervals. For bucketed jitter assign a difference to the later sent timestamp, allowing its predecessor in the same selected interval but outside the bucket. Tied sent timestamps are flagged; their index ordering is a deterministic convention.

Example: sent-order delays [20,35,25,40] ms yield differences [15,10,15], jitter=13.333333 ms. If a lost packet lies between the second and third matches, the 10 ms difference is gap-spanning but remains in the primary statistic. A second flow with [100,110] contributes one difference of 10 ms; pooled jitter=(40+10)/4=12.5 ms.

This is not RFC 3550 RTP interarrival jitter, standard deviation of latency, configured +/- jitter amplitude, or peak-to-peak variation. Label it explicitly. PacketStorm distribution and correlation must be known before translating configuration into an expected statistic. For independent uniform added delays in [-J,+J], the theoretical mean absolute difference is 2J/3, but this is only an illustrative model; queuing and correlated impairment invalidate it.

## 7. Byte accounting and throughput (MET-07–08)

Count all classified point-local observations independently of correlation outcome, including repeated transmissions and duplicate observations. Report observation counts and known-length counts per role, layer and scope. Capture duplication can inflate measured rates; do not silently deduplicate. Layer 3 is the default.

| Layer | Byte definition | Availability |
|---|---|---|
| L2 | Captured Ethernet frame length (caplen), including captured tags, padding and FCS if present | Valid Ethernet record; truncated frames contribute captured bytes only |
| L3 | Validated IPv4 total length, including IPv4 header/options and payload, excluding Ethernet padding | Complete validated IPv4 record |
| L4 payload | TCP segment payload or UDP datagram payload excluding transport header | Complete, unfragmented, validated supported transport |

TCP payload length = IP total length - IPv4 header length - TCP data offset in bytes. UDP payload length = UDP length - 8; validate UDP length against available IP payload and minimum header. TCP ACK-only or empty UDP payload has zero bytes, not missing. Invalid transport lengths are unavailable. For initial release ICMP and unknown protocols have L2/L3 but L4 unavailable unless a separately reviewed definition is adopted. IPv4 fragments contribute their individual L2/L3 bytes; L4 unavailable without validated reconstruction. No Ethernet preamble/IFG estimation or unique goodput initially. L2 is captured bytes, not physical wire utilization.

For layer l and role q, known bytes B_lq=sum of valid lengths of observations in I. Complete total is B_lq only if all relevant lengths are known; otherwise total and full-scope rate are unavailable and known subtotal/rate are separately labeled partial. A known subtotal is not an estimate of missing bytes. L2 truncated observations have known captured length but framing completeness warning. For an empty scope in a valid interval, L2/L3 bytes and rates are zero; L4 zero only for a scope with defined supported semantics, otherwise unavailable. Report known/total observation counts and completeness.

Average rate R_lq=8*B_lq/T bps; Mbps=R_lq/1e6. Offered uses sent point timestamps; delivered uses received point timestamps. Do not count only matched packets. Use full common interval duration, not first-to-last packet time of each flow. Peak is the maximum valid bucket rate, not instantaneous line rate. Report bucket width and actual peak bucket duration; short final buckets can produce large rates. If any bucket is incomplete, full-scope peak is unavailable; optionally show maximum known complete bucket as partial.

Example: 1,000 untagged UDP frames each with 100 payload bytes, IPv4 header 20, UDP header 8, Ethernet header 14, no FCS, over 1 second. L2=142,000 bytes / 1.136 Mbps; L3=128,000 / 1.024 Mbps; L4=100,000 / 0.800 Mbps. If 900 arrive inside I, delivered L3=115,200 bytes / 0.9216 Mbps. If 50 more arrive after I and 50 are eligible unmatched, cohort loss=5%, not 10%.

## 8. Duplication and repeated transmissions (COR-06–08)

Report repeated fingerprint observations by role and ambiguous component counts. A repeated fingerprint at the sent point may be a legitimate heartbeat, retransmission or capture duplication. A repeated received fingerprint may be a network duplicate, separate transmission or capture artifact. Do not equate unmatched received observations with duplicates. The conservative initial matcher does not generally establish a definitive network duplication rate; return unavailable unless independent evidence establishes attribution. Optional candidate excess count per component=max(0,R-S), labeled observation imbalance, not confirmed duplication. No TCP retransmission or unique goodput inference solely from IP ID, sequence number or fingerprint.

## 9. Reordering (MET-06)

For each directional flow, consider accepted pairs in the sent cohort. Sort by sent timestamp, then record index for deterministic display. For each pair in strictly increasing received timestamp order, mark reordered if its sent timestamp is strictly less than the greatest sent timestamp among pairs with strictly earlier received timestamps. Process equal received timestamps as a group before updating the maximum. Equal sent timestamps do not establish relative order. Report reordered count, matched sample count and percent=100*reordered/n for n>=2, otherwise unavailable. Report tie counts and label this a conservative observed reordering statistic; zero does not prove no reordering among excluded or tied observations. Count each reordered packet once, not all inversions. Aggregate counts across flows with n>=2 and their denominators; never compare order across flows.

Example: sent order A,B,C,D, distinct timestamps; arrival order A,C,D,B. B is reordered, count=1, rate=25%. A,C,B,D also yields one reordered packet. An ambiguous pair cannot be included. Received timestamps may extend beyond I for cohort matches.

## 10. Loss bursts and traffic gaps (MET-06)

Within each directional flow sort sent-cohort observations by sent timestamp. A confirmed observed loss run is a maximal consecutive sequence of eligible unmatched sent observations. Matched observations end runs; boundary-indeterminate, ambiguous and uncorrelatable observations break runs and mark neighboring runs censored. Interval edges also censor runs that touch them. Report count, lengths in packets, maximum observed run length, histogram, and censored-run counts. Do not merge across flows or intervals. For equal sent timestamps with mixed outcomes, treat the tied group as an uncertain ordering barrier; count unmatched observations but do not claim a definitive run through that group. For all-unmatched tied groups the count can be included as a block. Zero longest run is valid when eligible observations exist and none are lost; unavailable if no eligible observations exist. Report censored runs as observed lower bounds, not exact full burst lengths.

Example: M,U,U,M,U,A,U,U,M yields observed run lengths [2,1,2], longest=2; the latter two runs adjacent to A are censored. Eligible loss=5/8=62.5%. The ambiguous observation is excluded.

Source gaps are differences between successive sent point-local timestamps within a flow; arrival gaps are differences between successive received point-local timestamps within a flow. Include all classified observations, irrespective of matching. Sort by timestamp, report n-1 gaps, min/mean/max and optional percentiles; fewer than two observations means unavailable. Do not include interval edges as observed interpacket gaps; optionally show leading/trailing idle duration separately as censored. For aggregate traffic, pool within-flow gaps or separately label a combined point stream; never confuse them.

A long arrival gap alone is not proof of interruption: compare source activity and offered/delivered time series. A proposed optional gap threshold must be user-configurable and disclosed; no universal threshold is established. Event-based interruption duration and recovery time are deferred until synchronized event logs and explicit recovery criteria exist. P5 can be examined initially via time series, observed gaps, bursts and tail latency without inferring exact event timestamps.

## 11. Time-series metrics (MET-08–09)

Anchor buckets to a, with width H>0 (default 1 s, optional 100 ms). Bucket k=[a+kH,min(a+(k+1)H,b)); all timestamps and widths in integer ns. Number of buckets=ceil((b-a)/H). A timestamp exactly on an internal boundary belongs to the next bucket; b is excluded. Use actual overlap duration for partial last bucket. Sparse storage is permitted, but render empty buckets explicitly or with equivalent zero/undefined semantics.

Point-local counts, bytes and rates use observation timestamps. Cohort outcomes, loss and latency use sent timestamps; jitter uses later sent timestamp. A delivery after b still contributes to the appropriate sent bucket. Per-bucket loss denominator is eligible sent count in that bucket, not received count. Empty valid bucket: zero observation counts and supported byte rates; loss, latency and jitter unavailable. A bucket with no eligible sends has null loss even if ambiguous sends exist. A bucket with missing byte lengths has partial subtotal and null full rate. Report bucket sample counts and integrity flags. Do not average bucket rates without weighting by duration; do not average bucket loss percentages or percentiles.

Example: I=[0,2.5) s, H=1 s. L3 bytes [1000,2000,1000] yield rates [8000,16000,16000] bps, average=12800 bps, peak=16000 bps (report tied peak buckets or earliest deterministic choice). An observation at 1.0 s is in bucket 1; one at 2.5 s is excluded.

## 12. Flow and direction aggregation (FL-07)

Use a set of canonical directional flow IDs; overlapping selections must not double-count. Sum disjoint counts and known byte subtotals; propagate incomplete status. Compute loss from summed U and E. Compute rate from summed bytes and common duration. Pool accepted latency samples for exact quantiles; merge count, sum and stable second moments for mean and population std. For groups with n_i, mean m_i and population variance v_i, pooled mean m=sum(n_i*m_i)/N and pooled variance=sum(n_i*(v_i+(m_i-m)^2))/N. Jitter pools difference sums and counts, not flow averages. Reordering pools eligible flow-specific counts and denominators. Burst histograms pool within-flow runs; maximum is max of available flow maxima with coverage/censoring disclosed. Never create a cross-flow loss run or jitter sequence.

Example: flow A has 90 matched and 10 eligible unmatched, flow B has 9 matched and 1 eligible unmatched, flow C has 1 matched and 9 eligible unmatched. Aggregate loss=20/120=16.666667%, not mean(10%,10%,90%)=36.666667%. For latency samples [10,20,30] and [100], pooled mean=40 ms, median=25 ms, P95=89.5 ms; averaging the two flow medians would give 60 ms.

Combined direction throughput is summed traffic across directions, not a unidirectional link capacity or utilization. Report directional values alongside combined results. Arbitrary HTML selections must use exact additive sufficient statistics where possible. Quantiles require pooled samples or a documented approximate distribution; if unavailable, show N/A and offer CLI regeneration. Never average quantiles. Report approximation method and resolution if used. Keep exact precomputed summaries for standard scopes.

## 13. Distribution and report conventions

Histograms use documented shared edges per metric, half-open bins except final bin inclusive, with explicit underflow/overflow counts if edges do not cover all data. Counts reconcile with sample totals. Shared edges enable exact histogram addition across flows; histogram-derived percentiles are approximate and must be labeled. Visualization downsampling must not change canonical statistics. Display units, denominator, sample count, measurement interval, direction, layer, metric version and status. Round for presentation only (proposed: rates 3 decimal Mbps, latency 3 decimal ms, loss 3 decimal percent; show additional precision or threshold notation for nonzero values that would round to zero). CSV/JSON retain sufficient precision for verification. All renderers consume the same canonical result.

## 14. Impairment comparisons (IMP-03–05)

Use optional profile metadata for comparison only, never correlation. Current P1–P4 directional added delay: 25,50,200,300 ms; current jitter amplitude: +/-5,15,25,50 ms; directional loss: 0.25,0.5,1,2.5%. Proposed full directional jitter remains unconfirmed. P0 has no added impairment; P5 overlays P1/P2 with periodic transients. Preserve profile revision and actual directional configuration.

Compare mean observed latency with comparable P0 baseline plus configured added delay; delta of means is descriptive, not a per-packet subtraction. Queuing, traffic mix and capture fidelity affect comparison. Do not subtract percentiles to claim an added-delay distribution. Compare observed directional loss with directional configured loss in percentage points, with denominator and coverage. Independent round-trip two-packet failure probability is 1-(1-p_up)*(1-p_down), not the aggregate packet loss percentage; do not apply this model to correlated losses or application transactions without validation. Configured jitter amplitude is not measured mean absolute delay variation. Compare throughput with configured rate only after verifying PacketStorm accounting layer, direction, queue behavior and offered load; below-limit delivered throughput does not prove throttling. No automatic profile pass/fail thresholds or clinical conclusions.

## 15. Integrity, availability and reproducibility

Record capture SHA-256, capture format/resolution, interval and coverage bounds, effective W and reorder tolerance, endpoint mapping, tool/metric schema version, profile metadata, sample counts, exclusions, truncation, unexpected MACs, timestamp anomalies, fragment ambiguity, late-arrival suspicion and resource limits. Capture-drop evidence is known only when supported by capture metadata or external logs; otherwise unknown, not zero. Common SPAN destination reduces clock-domain problems but does not eliminate mirroring delay, host scheduling or timestamp error. Report observed transit delay rather than guaranteed physical propagation time.

Proposed statuses: valid (computed under stated assumptions), partial (known subtotal or conditional sample with exclusions), unavailable (no valid denominator/data or unsupported semantics), invalid (known integrity failure). Include reason codes; a numeric zero is not a status. Loss with exclusions may be computed conditionally and marked partial. Latency is conditional on accepted matches even when valid. No universal minimum eligibility threshold is established; show coverage and warnings, and defer acceptance thresholds until lab validation. If fatal processing failure prevents reconciliation, do not publish a normal completed report. A completed report can contain warnings or unavailable metrics.

## 16. Independent acceptance examples and invariants

| Case | Expected result |
|---|---|
| No relevant packets in valid interval | Counts zero; supported rates zero; loss/latency/jitter unavailable |
| One matched packet, delay 0 ms | Loss 0%; latency min/max/mean/quantiles 0; std 0; jitter unavailable |
| All 10 sent eligible unmatched | Loss 100%; delivery 0%; latency unavailable; observed longest run 10, censored at edges |
| All 10 sent ambiguous | E=0; loss unavailable; coverage 0% |
| Equal point counts, different identities | Loss from eligible unmatched sends, not count difference |
| Sent at 0.9 s, received 1.1 s, I=[0,1) | Cohort match and 200 ms latency; no delivered bytes inside I |
| Unmatched send at 9 s, coverage ends 10 s, W=10 s | Boundary-indeterminate, excluded from loss |
| Reversed timestamps | No negative accepted latency; anomaly and affected metric warning |
| Repeated IP ID, distinct complete payloads | Distinct fingerprints; correlate independently |
| Identical repeated packets with multiple plausible edges | Ambiguous, no fabricated latency |
| Truncated relevant packet with known Ethernet caplen | L2 captured bytes counted; L3/L4 unavailable under completeness policy |
| Unknown IPv4 protocol | L2/L3 supported, L4 unavailable; protocol-number flow |

Invariants: primary outcome counts reconcile per role; capture-wide matched counts equal; E<=N_s; defined loss and delivery sum to 100% within numeric tolerance; accepted delays lie in [0,W]; min<=median<=max and quantiles nondecreasing; byte counts nonnegative; bucket counts/bytes reconcile with interval totals; weighted bucket rates reproduce average for complete data; flow unions reconcile with totals; no raw payloads in standard reports. Test integer quantities exactly; floating results use explicit tolerances (proposed relative 1e-9 and absolute 1e-9 in reported units for small synthetic fixtures, adjusted only with justification). Timestamp fixture expectations must respect source resolution.

## 17. Decisions for review and validation

This draft selects population standard deviation, linear percentiles, sent-order mean absolute delay variation including disclosed gap-spanning differences, conservative reordering with tie handling, censored loss runs, point-local throughput and strict complete L3/L4 totals with partial known subtotals. These are proposed conventions, not claims of existing implementation. Default capture interval end handling and metric availability/status rules require integration review. No fixed runtime, memory, clinical or profile acceptance threshold is established. Confirm PacketStorm rate accounting, jitter distribution, actual IP ID behavior, capture timestamp fidelity, queue limits and W using lab data. Exact HTML arbitrary-selection percentiles depend on retained samples and report size. Baseline source and remote branch have not been independently verified in preparing this document.

Next: review this specification, prepare TEST_PLAN.md with independently constructed PCAP fixtures and expected values, then ROADMAP.md. Do not modify analyzer code until baseline audit and test strategy are complete.
