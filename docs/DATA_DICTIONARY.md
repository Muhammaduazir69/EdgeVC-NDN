# Data dictionary

Every simulation run writes the files below into `simulations/<scenario>/results/`, named `<Config>-<run>_<kind>.csv` (plus the OMNeT++ scalar file `<Config>-<run>.sca`). Times are simulated seconds. Requests sent before the warm-up time (`warmup`) are excluded from every summary metric.

## Variant labels

The `itervars` column of each summary carries `variant=<label>`. Labels map to the names used in the paper as follows.

| Label in data | Name in the paper | Meaning |
|---|---|---|
| `DIDVC` | EdgeVC | The edge router verifies the credential presentation against its local status list and re-encrypts the cached record for the requester |
| `DIDVC-full` | EdgeVC, full presentation on every request | Compact sessions disabled |
| `DIDVC-push`, `DIDVC-pull10`, `DIDVC-pull60` | EdgeVC dissemination variants | Status pushed by the issuer only, or pulled every 10 s / 60 s |
| `DIDVC-nobeacon` | EdgeVC without anti-entropy beacons | |
| `DIDVC-failclosed` | EdgeVC guard: fail-closed staleness bound | Issuer down 200 to 400 s; the edge refuses grants once its status list is older than 120 s |
| `DIDVC-sessions2` | EdgeVC guard: session table of two entries | Forces full presentations by evicting compact sessions |
| `DIDVC-issuerDown` | EdgeVC during an issuer outage | |
| `DIDVC-producer` | Producer-VC | The producer verifies; personalized copies are not cached |
| `DIDVC-key` | Key-split | Data from any cache, a per-requester key packet from the producer |
| `ABAC` | C-ABAC | Edge PEP asks a central PDP for every request |
| `ABAC-cache`, `ABAC-cache-push` | C-ABAC + cache, C-ABAC + cache + push | PEP decision cache, optionally invalidated by issuer pushes |
| `ABAC-par`, `ABAC-cache-push-par` | C-ABAC-par | The PEP fetches the record while the decision is pending |
| `ABAC-pdpDown`, `ABAC-cache-pdpDown`, `ABAC-cachepush300-pdpDown` | C-ABAC during a PDP outage | |
| `SCBAC` | BC-AC | Edge asks n = 4 validators, grants after q = 3 matching endorsements |
| `SCBAC-cache`, `SCBAC-cache-push` | BC-AC with endorsement cache | |
| `SCBAC-1down`, `SCBAC-2down` | BC-AC with one or two validators down | |
| `NDN`, `NDN-padded` | Plain NDN | No access control; `NDN-padded` adds 212 bytes to each Interest and 289 bytes to each Data, the size of EdgeVC's credential and protection fields |

The `framework` column gives the implementation class (`didvc`, `didvc_producer`, `didvc_key`, `abac`, `scbac`, `none`). The other `itervars` fields are the swept parameters of that configuration (see `omnetpp.ini`).

## `*_summary.csv` (one row per run)

| Column | Meaning |
|---|---|
| `config`, `itervars`, `label`, `repetition`, `run`, `scenario` | OMNeT++ run identity; `repetition` is the seed index |
| `framework` | Implementation class (see above) |
| `warmup`, `t_end` | Warm-up time and end of the run (s) |
| `interests` | Interests sent after warm-up |
| `legit`, `illegit` | Requests the policy and issuer permit / do not permit at send time (attack traffic excluded) |
| `tp`, `fn`, `tn`, `fp` | Legitimate delivered, legitimate not delivered, illegitimate denied, illegitimate delivered |
| `asr` | Access success rate = tp / legit |
| `ada` | Access denial accuracy = tn / illegit |
| `legit_nack_rate`, `legit_timeout_rate` | Share of legitimate requests answered by a NACK / timed out |
| `data`, `nack`, `timeout`, `pending` | Outcome counts; `pending` = unanswered when the run ended |
| `transitional` | Requests whose holder changed status while in flight; excluded from ASR, ADA and exposure |
| `latency_mean`, `latency_p50`, `latency_p90`, `latency_p95`, `latency_p99` | Delivery latency of legitimate deliveries, Interest sent to record decrypted (s) |
| `latency_normal_mean` | Same, excluding break-glass requests |
| `breakglass_n`, `breakglass_ok`, `breakglass_latency_mean`, `breakglass_latency_p95` | Break-glass requests the emergency rule permits, delivered, and their latency |
| `breakglass_scope_*`, `breakglass_unqualified_n`, `breakglass_unqualified_denied`, `audits_rejected` | 5G scenario only: break-glass requests within emergency scope, unqualified break-glass attempts and how many were denied, audit records the issuer rejected |
| `audits_sent`, `audits_received`, `audit_latency_mean` | Break-glass audit records signed at the edge, received by the issuer, and their delay (s) |
| `goodput_Bps`, `satisfied_per_s` | Plaintext bytes delivered per second; legitimate deliveries per second |
| `decision_delay_mean`, `decision_delay_grant_mean`, `decision_delay_p95` | From the Interest's arrival at the deciding node to the decision (s) |
| `decision_cpu_modeled_mean` | Simulated CPU time per decision from the calibrated cost table (s) |
| `decision_cpu_measured_mean` | Wall-clock time of the real OpenSSL call on the machine that ran the simulation; diagnostic only, not used in the papers, varies between machines |
| `decisions`, `grants`, `stale_grants` | Decisions taken; grants; grants to a holder already revoked or suspended at the issuer |
| `edge_cs_hit_ratio`, `transit_cs_hit_ratio`, `decision_cache_hit_ratio` | Content Store hit ratios at edge and transit routers; decision or endorsement cache hit ratio |
| `reencapsulations`, `reencap_cpu_mean` | Proxy re-encryptions performed and their mean CPU time (s) |
| `service_busy_max_s`, `service_util_max`, `service_served` | Busiest authorization service: busy time (s), utilization, requests served |
| `attack_n`, `attack_delivered` | Adversary Interests and how many yielded a decryptable record |
| `lifecycle_intervals`, `intervals_with_stale_grant` | Revocation/suspension intervals after warm-up, and those with at least one stale grant |
| `exposure_mean`, `exposure_max`, `exposure_revoke_mean` | Revocation exposure: time from the status change to the last stale grant in that interval (s); `_revoke_` = revocations only |
| `inactive_sent`, `inactive_delivered`, `inactive_delivery_ratio` | Requests by holders inactive at send time; delivered; ratio |
| `e2e_exposure_mean`, `e2e_exposure_max` | End-to-end exposure seen at the consumer (s), whichever node served the record |
| `apply_latency_mean`, `apply_latency_p95`, `apply_latency_max` | Time from the issuer publishing a status version to each enforcement point applying it (s) |
| `convergence_mean`, `convergence_max` | Time until the last enforcement point applied a version (s) |
| `bytes_total`, `bytes_access_control`, `ac_overhead_ratio` | Link bytes in total, bytes spent on access control, and their ratio |
| `bytes_per_satisfied`, `ac_bytes_per_satisfied`, `ac_bytes_per_interest` | Bytes per legitimate delivery and per Interest |
| `bytes_protection`, `protection_overhead_ratio` | Bytes for record protection (AEAD tag, PRE capsule, signature) and their share |
| `edge_cs_cross_share` | Share of edge cache hits served to a requester other than the one whose request filled the entry |
| `local_hits` | Requests answered from the first-hop edge router's Content Store |
| `bytes_<class>`, `pkts_<class>` | Link bytes and packets per class: `interest_base`, `interest_auth`, `interest_credential`, `data`, `data_protection`, `nack`, `authz` (PEP to PDP), `endorse` (PEP to validators), `vc_issue`, `identity_update`, `status_delta`, `status_snapshot`, `status_sync`, `audit` |

## `*_interests.csv` (one row per Interest; detailed runs only)

`id`, `consumer` (module id), `holder_active` (1 if the holder was active at send time), `role`, `unit`, `t_send`, `name` (NDN name), `sensitivity`, `expected` (1 if the request should be granted), `attack` (1 for adversary traffic), `attack_type` (`replay`, `forged_vc`, `stolen_vc`, `tampered_vc`, `did_spoof`, `no_credential`), `break_glass`, `presentation` (1 if a full credential presentation was attached), `interest_bytes`, `outcome` (0 Data, 1 NACK, 2 timeout, -1 pending), `nack_reason` (see verdicts), `t_resp`, `decrypt_ok`, `plain_bytes`.

## `*_decisions.csv` (one row per access decision)

`t`, `node`, `requester`, `name`, `verdict`, `decision_delay` (s), `modeled_cpu` (s), `measured_cpu` (s, diagnostic), `cs_hit`, `dc_hit` (decision-cache hit), `break_glass`, `attack`, `rule` (policy rule that fired), `stale_grant`.

Verdict codes: 0 grant, 2 bad signature, 3 suspended, 4 revoked, 5 expired, 6 presentation needed, 8 replay, 9 policy deny, 10 forged credential, 11 binding mismatch, 12 no credential. NACK reasons in the interest log use 3, 4, 5, 6 and 8 as above and 2 for every other denial.

## `*_applies.csv` (status propagation)

`version` (status-list version), `kind` (`revoked`, `suspended`, `reactivated`, `identity`), `t_publish`, `node` (enforcement point), `t_apply`.

## `*_lifecycle.csv` (authoritative credential status at the issuer)

`requester`, `status_index`, `status` (0 active, 1 revoked, 2 suspended), `t_start`, `t_end` (-1 if open at run end), `stale_grants`, `last_stale`.

## `*.sca`

OMNeT++ scalar result files (network-wide and per-module statistics, including the Simu5G radio statistics in the 5G scenario). Open with the OMNeT++ IDE or `opp_scavetool`.
