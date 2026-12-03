# Changes in revision 2

## New components

| Directory | Purpose |
|---|---|
| `verification/model_check.py` | Exhaustive explicit-state model checker for variants A, A* (adversarial PREPARE interface) and V with views 0–1, Byzantine witnesses, adversarial collectors and bounded storage rollback; symmetry reduction; shortest counterexamples; closed-form checks of withdrawal availability, execution availability, stall characterisation and V's one-view recovery. |
| `verification/impl_check.py` | Implementation-level exhaustive exploration of the real `FenceWitness` code (Ed25519, SQLite) with serialised-state restore; certificates assembled from real signatures; reachable-state conformance with the abstract model. |
| `verification/tests/` | Unit tests for the model checker. |
| `forensics/src/forensics.py` | Public-key-only extraction and verification of culprit records from conflicting FINAL/FENCE certificates; same-view FINAL conflicts; accountable auditor. |
| `forensics/src/forensics_experiment.py`, `forensics/tests/` | Experiments E1–E5 (all compromised sets and intersections, storage rollback, framing attempts, record mutations, auditor integration) and unit tests. |
| `network/src/witness_server.py`, `net_bench.py` | One witness per OS process over TCP with WAL + `synchronous=FULL`; parallel-broadcast collector; LAN, Regional and WAN delay profiles; closed-loop throughput. |
| `race/race_des.py` | Discrete-event race between execution and withdrawal for A and V with separate, split and sequenced collectors, crash faults and V view changes; cross-validation by replaying schedules through the real witness classes. |
| `scaling/scale_bench.py` | Certificate size and offline verification time for n = 4…31. |
| `make_figures_v2.py` | Figures 2 and 4–7 of the revised manuscript. |

## Changed files

* `reproduce.py`: runs and checks the new stages (`--revision-only`, `--network quick|full`); strips run times before comparing model-checking outputs; checks certificate sizes and timing directions.
* `README.md`: new evidence map.
* `requirements.txt`: unchanged dependencies; Graphviz optional.

## Original code

In revision 2 the protocol, ledger and extension code of the first submission was unchanged. Revision 3 restricts the witness interface of variant A (see below); all original deterministic results are still reproduced byte-for-byte by `reproduce.py`.

# Changes in revision 3 (response to the external review)

| Review item | Change | Regression test |
|---|---|---|
| Rollback model lost released signatures | `verification/model_check.py`: each witness record now holds durable state, the history of released PREPARE/FINAL/FENCE/VIEW signatures, and a rolled-back flag; certificates are assembled from histories; the budget `r` counts distinct witnesses, each of which may be rolled back repeatedly. A* removed. | `verification/tests/test_model_check.py` (signature released before rollback stays usable; same witness rolled back twice; distinct-witness budget; rollback before/after quorum; VIEW reports survive rollback) |
| Gap between specification A and implementation A* | `protocol/src/xxxii_core.py` and `ledger/src/xxxii_core.py`: `FenceWitness.prepare/final` accept execution (COMMIT) events only; withdrawal reaches terminal evidence only through `fence()`. | `protocol/tests/test_xxxii.py` tests 41–42 |
| Conformance only by reachable state sets | `verification/impl_check.py`: compares successor state and observable output for every reachable state, local-state class and offered request, plus certificate availability; offers PREPARE(REVOKE), which must be refused. | `test_transition_agreement_and_mutant_detection` (a seeded model bug yields 22 mismatches) |
| Collector counted unverified replies | `network/src/net_bench.py`: per-reply Ed25519 verification against the exact statement, de-duplication, FIFO links, explicit NO_QUORUM/TIMEOUT status, `CollectorError` instead of `assert`; three placements for delay profiles; five independent throughput runs; p99. | `network/tests/test_collector.py` |
| V termination claim broader than proven | Claim narrowed in the manuscript; V's limits documented. | `verification/tests/test_v_liveness_limits.py` (NEWVIEW storm over five views; lock rule) |
| Service-time provenance | `race/calibrate_service_times.py` with raw CSV; `race/race_des.py` loads the calibration, adds a 0.5x/2x sensitivity sweep, a payer-near topology, and separates STALLED (durable votes exclude both outcomes) from BLOCKED_OFFLINE. | covered by deterministic result comparison in `reproduce.py` |
| Conformance did not cover rollback | `verification/impl_check_rollback.py`: the implementation explorer restores witness databases to their initial image under a budget of distinct witnesses, keeps every returned signature with the collector, and compares transitions, certificate availability and reachable states with the model (`Model.record_successors`, `Model.rolled_back`); results in `IMPL_CHECK_ROLLBACK.json`. | `RollbackConformanceTest` in `verification/tests/test_model_check.py` (agreement; the reviewer's schedule is reachable; a history-erasing model is detected) |
| V acceptance cases | Delayed older-view requests; alternating collectors followed by a single recovery driver with f silent witnesses. | `verification/tests/test_v_liveness_limits.py` |
| Race topologies | `race/race_des.py`: `WAN-bank-near` profile, the mirror image of `WAN-payer-near`. | covered by deterministic result comparison in `reproduce.py` |
| Forensics API levels | `forensics/src/forensics.py`: witness-pair level (`extract_equivocation_pairs`, `verify_equivocation_pair`) separated from strict principal- and registration-validated evidence (`extract_culprits`, `verify_culprit_record`); `AccountableAuditor` requires a bound verifier and the registration lookup. | `forensics/tests/test_forensics.py` |

All deterministic results of the original stages (split recovery, protocol, ledger, extension) are unchanged by the witness-interface restriction and are still reproduced byte-for-byte.

# Changes in revision 4 (response to the second expert review)

| Review item | Change | Regression test |
|---|---|---|
| Unbounded wait after a quorum (network collector) | `network/src/net_bench.py`: `drain(background, timeout)` waits at most `DRAIN_TIMEOUT` (5 s) for outstanding replies and cancels the rest; a lost connection fails all pending requests with `ConnectionError`; cancelled requests leave no pending entry; replies are matched by request id, so late replies never count for a later operation; the obtained certificate is independent of cleanup; `Cluster.stop` tolerates exited processes; `phase` uses `cl.phase_timeout`. The full benchmark was rerun. | `network/tests/test_collector.py`, `ProcessCollectorTest` (stopped and killed witness processes: one silent witness, certificate, cleanup and next operation; two silent witnesses, bounded TIMEOUT; two lost connections, fast NO_QUORUM) |
| FIFO tie at zero delay (network collector, found by an intermittent test failure during reproduction) | `phase` placed a zero-delay message at the same instant as an earlier message still waiting on the same connection, so their order depended on floating-point rounding; it is now strictly later. The benchmark profiles use either zero delays everywhere (LAN, where no message is ever waiting) or positive delays everywhere, so the benchmark behaviour is unchanged. | `test_fifo_link_preserves_request_order` |
| Reply direction not FIFO (race simulation) | `race/race_des.py`: replies use a FIFO per physical connection; with the sequenced collector all logical collectors share one connection and one verification queue. Also fixed: arrivals of requests sent at negative offsets were moved to time 0 (FIFO default 0.0, now -inf), and the abstract VIEW certificate read (witness, report) pairs instead of reports (a locked report would have raised; no revision-3 run raised). | `race/tests/test_race_model.py` (reviewer's 100 ms / 2 ms case; independent connections; shared sequenced connection) |
| Time model | `race/calibrate_service_times.py` measures 18 whole handlers per variant, stage, value and outcome (including refusals and view-1 PREPARE with and without a lock) and 3 collector verification costs; `race_des.py` runs an explicit FIFO queue per witness, charges the whole-handler time of the path taken when a message starts, and verifies replies sequentially at each collector; sensitivity scales each variant separately and pairs opposite scales. Race sweep, replay, Figure 6, Table 9, Tables A3 and A4 regenerated. | `race/tests/test_race_model.py` (exact composition of FENCE time and sequential verification; refusal cost; V path costs; calibration covers every key; replay agreement) |
| Strict audit for higher views | `ledger/src/xxxiii_ledger.py`: `CertificateVerifier.verify_execution(cert, tx, view_cert)` verifies execution certificates of any view with the VIEW certificate of that view (reports, locks with principal signatures, forced value) and returns VALID, INVALID or MISSING_VIEW_EVIDENCE; `verify` (ledger application) still accepts view 0 only. `forensics/src/forensics.py`: `extract_culprits(..., view_cert)` and `AccountableAuditor.submit(..., view_cert)` return INCOMPLETE_EVIDENCE (never NO_VALID_CONFLICT) when a higher-view certificate comes without its VIEW certificate. | `forensics/tests/test_forensics.py`, `HigherViewEvidenceTest` (views 0, 1, 2 valid; tampered, wrong-view, short, duplicate and forcing VIEW certificates; missing evidence) |
