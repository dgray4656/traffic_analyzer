# Traffic Analyzer — Implementation Roadmap

**Version:** 0.1.0 — Draft for review  
**Date:** 2027-01-01  
**Repository:** https://github.com/dgray4656/traffic_analyzer  
**Branch:** `refactor/analysis-correctness`  
**Original code baseline:** `f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a`  
**Planning checkpoint:** `6f67ed0` (reported successful push; verify before implementation)

## 1. Purpose and authority

Deliver a trustworthy, local, single-profile IPv4 traffic analyzer for the two-point combined capture used in the medical equipment WAN impairment lab. This roadmap orders work and defines exit criteria; it does not replace the mathematical or functional specifications or authorize a merge. No clinical safety or device acceptance claims are implied.

| Authoritative document | Approved checkpoint | Role |
|---|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | `12eb359` | Scope, MUST/SHOULD/FUTURE requirements |
| [DESIGN.md](DESIGN.md) | `779e313` | Target architecture and design constraints |
| [METRICS.md](METRICS.md) | `c6f5c6f` | Mathematical contract and availability rules |
| [TEST_PLAN.md](TEST_PLAN.md) | `6f67ed0` | Independent verification and release gates |

The approved documents retain draft headers; their reviewed commits are the working reference. Resolve conflicts explicitly with the owner before changing behavior. Do not silently change a test oracle to accommodate implementation. Record approved changes in the relevant specification and traceability table. All MUST requirements need passing evidence; SHOULD deferrals require documented rationale and owner review. FUTURE items are not initial-release gates.

## 2. Scope and priorities

Initial release: manual single-profile combined captures, two IPs/four MACs, both directions, all IPv4 protocols, automatic flow discovery and selection, conservative packet correlation, loss/latency/jitter/throughput and diagnostics, structured exports and offline interactive HTML. Typical captures are 100 MB–1 GB. Preserve the six environment variables and uv workflow; L3 throughput is default, L2 and supported L4 payload rates remain available.

Defer automated multi-profile event ingestion, event-based recovery, transport goodput, physical wire utilization and IPv6 expansion. Preserve interval abstractions for later work. Do not add a database, server, GPU processing or concurrency without measured need and approval. P5 single-profile overlay analysis remains in scope; automated transition attribution is future work.

## 3. Milestone map

| ID | Deliverable | Dependencies | Verification gate |
|---|---|---|---|
| M0 | Baseline audit and coordination rules | Approved roadmap | A (partial) |
| M1 | Independent fixtures and regression infrastructure | M0 | A |
| M2 | Reader, decoder, classification and fingerprint | M1 | B (partial) |
| M3 | Correlation and capture boundaries | M2 | B (partial) |
| M4 | Flow and metrics engine | M3 | B |
| M5 | Configuration and CLI integration | M4 | C (partial) |
| M6 | Canonical results and structured exports | M5 | C (partial) |
| M7 | Offline interactive HTML | M6 | C |
| M8 | Performance and resource validation | M7 | D |
| M9 | Actual lab validation | M8 | E |
| M10 | Release preparation and owner approval | M9 | F |

Gate letters correspond to TEST_PLAN.md section 15. Work may be split into smaller commits; fixture development for later milestones may proceed early, but no gate is passed by a partial implementation. No calendar estimates are committed before the audit.

## 4. M0 — Baseline audit

Start with read-only inspection. On the owner's Windows checkout, record:

```cmd
git status --short --branch
git remote -v
git fetch origin
git rev-parse HEAD
git rev-parse origin/refactor/analysis-correctness
git log -8 --oneline
git diff --stat f54990c9c445709c5b37a7cc9c8fe9ba93c29b3a HEAD
git ls-files
uv --version
```

Verify expected branch and ancestry, inspect any differences from the planning checkpoint (including the roadmap commit), and stop for unexpected divergence or tracked local edits. Do not reset, clean, stash or overwrite user work. `output.txt` was previously untracked; leave it alone until its purpose is confirmed. Redact remote credentials if present. Inspect source, generator, README, pyproject, lockfile, example environment, ignore rules, entry points and existing tests. Never request the real .env or sensitive captures for repository review.

Record Python/uv versions, dependency constraints, actual invocation, current outputs and failure modes. After reviewing code for side effects, run existing tests and a small synthetic smoke test in an isolated environment with dummy configuration. Use `uv sync --locked` if compatible; do not regenerate the lockfile merely to make baseline setup succeed. Record setup blockers. Compare preliminary defect hypotheses against actual code and reproduce before labeling them confirmed. Candidate issues include count-difference loss, payload extraction, rate units, matched-only throughput, fixed header additions, FIFO identity pairing, negative delay clamping and generator pairing.

Deliver a baseline audit report (proposed `docs/BASELINE_AUDIT.md`), a gap/requirement matrix, reproducible commands and proposed package migration. Create concise `AGENTS.md` after owner review of audit findings. Exit: exact source revision and environment recorded, baseline behavior or blockers documented, no production changes, owner agrees on migration approach.

## 5. M1 — Independent test infrastructure

Introduce pytest under uv after dependency review. Establish deterministic micro-fixtures, scenario manifests, independent expected values and a small exhaustive matching oracle. Separate generator from production analyzer; do not import production matching or metric functions into expected-value calculation. Distinguish synthetic ground truth from observable truth. Use dummy IP/MAC values and payloads; no medical captures in Git.

Implement tests for T01–T14 incrementally, starting with minimal regression fixtures and the numerical examples in METRICS.md. Record expected baseline failures separately from newly required features. Register performance/lab markers; default suite is fast and offline. Optional Hypothesis, Scapy, tshark, pytest-cov and psutil require justification; do not install all by default.

Exit (Gate A): independent fixtures and expected results reviewed, representative baseline failures reproduced or explicitly unresolved, test invocation documented, requirement-to-test mapping established. No substantive refactor before this gate. Expected failures do not count as release passes.

## 6. M2 — Packet ingestion and identity

Implement streaming capture reader, timestamp/length metadata validation, Ethernet/VLAN and IPv4 decoding, exact endpoint classification and protocol-independent flow identity. Preserve original bytes for invariant fingerprinting rather than reserializing parsed packets. Include IP ID, invariant lengths/fragment information and BLAKE2b-128 content digest according to DESIGN.md; exclude mutable routing fields. Handle truncation, unknown protocols, fragments and unsupported transformations explicitly. Do not assume IP ID uniqueness. Verify dpkt metadata fidelity and PCAPNG scope; record any permitted SHOULD deferral.

Exit: IN and COR-01–03/09 applicable tests pass, including repeated/zero/wrapped IDs, differing payloads, routed MAC/TTL changes, malformed records and fragment cases. Independent frame inspection confirms fixture encoding. No raw payload retention beyond processing needs.

## 7. M3 — Correlation and boundaries

Implement bounded time-constrained one-to-one matching per directional fingerprint. Follow conservative ambiguity policy and independent graph oracle; never select arbitrary FIFO/nearest candidates solely to maximize coverage. Handle repeated identities, duplication uncertainty, reordering, negative timestamps, late arrivals and resource limits. Keep configured impairment metadata out of matching decisions. Correlate across capture boundaries before assigning sent cohorts; distinguish boundary-indeterminate observations from eligible unmatched sends. Default window proposal is 10 seconds, not a guaranteed maximum transit time.

Exit: COR-04–08 and CAP tests pass; no observation reuse, no fabricated delay, reconciliation invariants hold, overflow explicitly disclosed. Stress long ambiguity chains and timestamp disorder. Review memory bounds and actual coverage before considering any policy relaxation.

## 8. M4 — Flow and metrics engine

Implement automatic directional flows and conversation grouping, deterministic capture-specific IDs and selected-flow aggregation. Apply METRICS.md exactly: eligible loss denominator and coverage, matched latency samples, population deviation, interpolated quantiles, within-flow jitter, conservative reordering and burst/gap measures. Independently count offered and delivered L2/L3/L4 bytes by observation time; do not require matches for throughput. Respect half-open intervals, partial buckets, sent-cohort versus arrival-time semantics and unavailable values. Pool underlying samples or sufficient statistics rather than averaging flow percentages or quantiles.

Exit (Gate B): T01–T11 applicable core tests pass; independent numerical oracles reconcile; P0–P5 fixtures and metadata-independence tests pass. Any mandatory missing functionality blocks the gate. Core engine usable without HTML or CLI formatting.

## 9. M5 — Configuration and CLI

Integrate validated environment configuration, optional test metadata, measurement interval, correlation window, bucket width, flow listing and selection, direction and layer controls. Preserve six existing environment names; document intentional CLI changes and precedence. Keep machine-readable output separate from diagnostics. Establish actionable errors and exit codes. Verify actual entry point before documenting commands.

Exit: clean temporary-directory runs with dummy configuration, defaults and overrides tested; invalid inputs fail clearly; selected-flow output agrees with core engine; no credentials in logs.

## 10. M6 — Canonical results and structured exports

Define versioned result schema and publish consistent `summary.json`, `flows.csv`, `timeseries.csv`, `latency_distribution.csv`, `diagnostics.json` and `manifest.json`. Include capture hash, tool version, effective nonsecret configuration, measurement interval, units, coverage and warnings. JSON null/CSV blank with status for unavailable values; no nonfinite numbers. Protect CSV from formula injection and avoid raw payload exposure. Use staged output publication and explicit completion status; failed analysis must not masquerade as completed report.

Exit: T12 structured-output tests pass, exports reconcile with canonical results, independent hash check succeeds, repeated runs agree except documented volatile metadata. Verify output path safety and input-change detection.

## 11. M7 — Offline interactive HTML

Implement self-contained local HTML, proposed Plotly/Jinja2 after dependency review. Provide flow/direction/layer selection, latency and throughput time series, loss, distributions, warnings and metadata. Exact additive metrics for arbitrary selections; exact precomputed percentiles for supported selections, otherwise explicitly approximate or unavailable with CLI regeneration guidance. Never average percentiles or use chart downsampling to alter canonical metrics. Escape untrusted metadata and prevent external requests.

Exit (Gate C): T12 full reporting tests pass; browser offline checks include selection, zoom, hover, empty results, warnings, privacy and cross-format reconciliation. Record browser/version and report size. No server required.

## 12. M8 — Performance validation

Benchmark 100 MB, 500 MB and 1 GB captures with small and large frames; include dense repeated identities, sparse long duration and near-window delays. Generate large fixtures locally, record seed/hash and actual size. Measure analysis-only and full reporting separately, at least three repetitions where practical, on documented hardware. Record wall time, records/s, peak RSS, pending state, exclusions, sample counts and output size. Compare baseline where runnable. Use profiling to guide changes; rerun correctness suite after optimization. Optional 5 GB stretch target is not mandatory.

Exit (Gate D): representative captures complete without crash or silent data loss, expected results reconcile, resource limits behave explicitly, practical runtime/RSS/report-size budgets reviewed with owner. No numerical performance budget is approved yet; do not invent one or waive correctness for speed.

## 13. M9 — Actual lab validation

Owner collects authorized local captures, beginning with P0 and controlled sequence-numbered UDP where feasible. Record actual PacketStorm directional settings, profile revision, UTC measurement times, capture guards, snaplen/link type, timestamp resolution and available drop counters. Verify four-MAC mapping, IP ID behavior, TTL, fragmentation, representative matches and delays using Wireshark/tshark independently. Assess SPAN/VM loss and timing bias; common clock does not guarantee capture fidelity.

Repeat P1–P4 and P5 overlay with representative traffic. Confirm rate enforcement layer, jitter distribution/correlation, queue behavior, drop versus hold semantics and whether revised full directional jitter is deployed. Compare W sensitivity (e.g. 5/10/30 s), coverage, ambiguity and late arrivals; do not force agreement with configured impairments. Keep captures local; share sanitized counts/diagnostics only when needed.

Exit (Gate E): T14 evidence and discrepancies documented, owner approves practical measurement-quality criteria and observed limitations. If lab access or data is unavailable, gate remains open; synthetic success alone is insufficient for reliance on results.

## 14. M10 — Release preparation

Review all MUST requirements against passing test evidence; document SHOULD deferrals and FUTURE exclusions. Run full applicable suite, review dependency lock, privacy, reproducibility, packaging, README, CLI help and migration notes. Resolve correctness-critical defects; document remaining limitations. Prepare release candidate commit and proposed version only after reviewing current versioning conventions. Owner approves release and merge into main explicitly; no automatic merge, tag or push to main. Retain original baseline and milestone history for rollback/comparison.

Exit (Gate F): approved acceptance evidence, release notes and explicit owner authorization. No skipped or expected-failure mandatory test counts as passing. If gate fails, return to relevant milestone and rerun dependent checks.

## 15. Git workflow and agent coordination

Use `refactor/analysis-correctness` until owner authorizes a different strategy. One active implementation agent at a time (ChatGPT, Hermes or another agent); owner controls handoff. Before each session verify branch, HEAD, upstream and worktree; do not assume previous push succeeded. Avoid unrelated formatting, dependency churn or broad staging (`git add .`). Review explicit paths and staged diff; commit coherent changes with descriptive messages and associated tests. Push only after owner authorization or owner execution. Never force-push, rewrite shared history, delete branches or discard work without explicit approval.

Proposed commit examples (not existing commits):

- `test: add independent routed UDP correlation fixtures`
- `fix: account for eligible unmatched transmissions`
- `feat: add directional flow aggregation`
- `feat: export canonical analysis results`

If an implementation step is blocked, preserve evidence and report it; do not silently substitute a different scope. For rollback prefer a reviewed revert on the shared branch, not destructive reset. Evaluate `.gitattributes` and `.gitignore` separately after audit; CRLF warnings alone are not defects. Do not delete or ignore `output.txt` without confirming its role.

Proposed root `AGENTS.md`: point to five approved documents; specify uv/test commands once verified; enforce independent oracles, no secrets/captures, no silent uncertainty suppression, no unapproved dependency/scope changes, and explicit handoff. Do not create competing agent instructions without inspecting existing files.

Handoff record template (proposed `docs/PROGRESS.md` or equivalent maintained log):

```text
Active agent / owner authorization:
Branch / starting HEAD / ending HEAD:
Milestone and requirement/test IDs:
Files changed and rationale:
Commands executed / actual results:
Known failures, blockers and deferred decisions:
Untracked or uncommitted work:
Push status (verified or reported):
Next bounded task and acceptance criteria:
```

## 16. Evidence and change control

Maintain requirement-to-test mapping with test ID, fixture, expected/actual result, commit, status and evidence location. Use statuses not started, in progress, pass, fail, blocked, deferred (approved SHOULD only), future. Record environment, commands, fixture hashes and benchmark conditions. Keep large artifacts and sensitive captures outside Git; commit sanitized summaries and reproducible fixture definitions. Do not mark tests passed unless executed successfully. Revisit downstream gates when an upstream assumption changes.

Proposed commands after infrastructure exists (not verified current commands):

```cmd
uv sync --locked
uv run pytest -m "not performance and not lab"
uv run pytest -m performance
```

Manual lab validation is documented separately. Add coverage/property-test commands only after dependencies and markers exist. Any specification change requires owner review, updated document and tests, and a recorded rationale before implementation.

## 17. Open decisions and risks

| Risk / decision | Resolve by | Mitigation |
|---|---|---|
| Existing source and CLI differ from target | M0 | Audit before migration |
| PCAPNG metadata or link-type limitations | M0/M2 | Verify actual formats; explicit deferral if permitted |
| Repeated identities reduce eligibility | M3/M9 | Conservative ambiguity and coverage diagnostics |
| Fragmentation or capture truncation | M2/M3 | Explicit unsupported/uncertain status |
| Long queues exceed correlation window | M3/M9 | Window sensitivity and boundary diagnostics |
| SPAN/VM timing and observation loss | M9 | Independent checks and documented limits |
| Rate layer, jitter revision and P5 semantics | M9 | Record actual settings; no inferred truth |
| Arbitrary HTML selection percentiles | M7 | Exact, labeled approximate or unavailable |
| Runtime, RSS and report size budgets | M8 | Measured budgets and owner review |
| Agent conflict or scope drift | Every milestone | Single writer, explicit handoff and review |

## 18. Immediate next action

Owner reviews and commits this roadmap. Then begin M0 only: verify branch and source, inspect baseline and prepare the audit. Do not begin implementation until audit findings and test infrastructure plan are reviewed. The exact package layout, dependencies, performance thresholds and lab acceptance thresholds remain open. No source audit, tests, benchmarks, repository edits or remote verification were performed in preparing this roadmap. The planning checkpoint is based on the owner's Git output.
