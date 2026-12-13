# EdgeVC-NDN

Simulation code, scenario configurations, run summaries and analysis scripts for the manuscript

> **EdgeVC: Verifying Credentials Where the Cache Is, for Revocable Access Control in Named Data Networking**
> Muhammad Uzair and Bassma G. Aldahlan. Submitted to the *Journal of Network and Systems Management* (Springer).

EdgeVC lets the NDN edge router verify W3C Verifiable Credentials and `did:self` identifiers, check them against a locally replicated, issuer-signed status list (Bitstring Status List with signed deltas, one-hop anti-entropy beacons, periodic snapshots and a fail-closed staleness bound), and re-encrypt one cached ciphertext per requester with single-hop proxy re-encryption (Umbral-style KEM on P-256). A record is encrypted once and cached once, and the decision is taken where the cache is. The paper compares EdgeVC with a central policy decision point (C-ABAC, with decision caching, pushed invalidation and speculative fetch), a validator quorum (BC-AC), verification at the producer (Producer-VC), a key-split design and plain NDN, all over the same data plane, the same OpenSSL cryptography and the same calibrated CPU costs.

## Contents

| Path | What it holds |
|---|---|
| `src/`, `ned/` | The NDN simulator written for this study (forwarder with CS/PIT/FIB, consumer, producer, issuer, PDP and validators, the enforcement engine, status list, proxy re-encryption, metrics) |
| `simulations/campus/` | The hospital-campus network (`HospitalCampus.ned`), every experiment (`omnetpp.ini`), the calibrated CPU cost table (`cost_model.txt`) |
| `simulations/campus/results/` | One summary per run, 1,080 runs (`<Config>-<run>_summary.csv`) |
| `fhir_corpus/` | Synthea 10-patient sample bulk FHIR export used as record content (synthetic patients) |
| `paper_analysis/` | Scripts that regenerate every number, table and result figure of the paper |
| `docs/screenshots/` | Unedited OMNeT++ Qtenv screenshots of every scenario |
| `docs/DATA_DICTIONARY.md` | Every column of every output file, variant labels, verdict and status codes |

## Full dataset (Figshare)

Per-request logs (Interests, decisions, status applies, credential lifecycle), the OMNeT++ scalar files, console logs and the screenshots are archived as a separate dataset on Figshare (EdgeVC-NDN dataset; the DOI is listed here once the record is public). Each archive keeps the repository paths, so unzipping it at the repository root places every file where the scripts expect it.

| Archive | Contents |
|---|---|
| `EdgeVC-NDN_run_summaries.zip` | 1,080 run summaries and the measured cost-model report |
| `EdgeVC-NDN_per_request_logs.zip` | `_interests`, `_decisions`, `_applies`, `_lifecycle` logs of the 180 detailed runs |
| `EdgeVC-NDN_scalar_results.zip` | 1,080 OMNeT++ `.sca` files |
| `EdgeVC-NDN_run_console_logs.zip` | Cmdenv console output of every run |
| `EdgeVC-NDN_scenario_configuration.zip` | `omnetpp.ini`, `HospitalCampus.ned`, `cost_model.txt` |
| `EdgeVC-NDN_simulator_screenshots.zip` | The 13 screenshots shown below |

## Scenario

A hospital campus: a data center (producer, credential issuer, PDP, validator 0) joined to the campus backbone by a metro link of delay `dcDelay` (2 ms unless swept); three building cores, each serving two edge routers paired by a redundancy link; validators 1 to 3 at the cores; fifteen clinicians with roles, units and clearances, each attached to an edge router of its own unit's building. Each run lasts 600 s of simulated time with a 20 s warm-up; every clinician sends 4 Interests per second over a catalog of 10,000 records with Zipf popularity (alpha = 0.8). Content Store sizes: edge 300, core 500, backbone and data-center router 1,000. Credentials are suspended at rate 0.005 /s and revoked at 0.002 /s unless a configuration changes it. Seeds are fixed per repetition, and every configuration changes one factor against this baseline, with all designs run in lockstep on the same seeds.

| Configuration | Purpose | Swept factor | Runs |
|---|---|---|---|
| `Main` | All designs at the baseline operating point | design (13 variants) | 130 |
| `Distance` | Distance between campus and data center | `dcDelay` 0, 1, 5, 10, 20, 40 ms | 150 |
| `Scale` | Number of clinicians (offered load) | 15, 30, 60, 120 clinicians | 100 |
| `CacheSize` | Edge cache capacity | edge CS 0, 50, 150, 300, 1000 | 100 |
| `Popularity` | Content popularity skew | Zipf alpha 0.6, 0.8, 1.0, 1.2 | 80 |
| `Revocation` | Revocation and suspension dynamics, status dissemination (push, pull 10 s, pull 60 s) | design, elevated event rates | 110 |
| `Loss` | Status dissemination under lossy links, with and without beacons | packet error rate 0, 0.001, 0.01, 0.05 | 80 |
| `Failure` | Outage of the issuer, PDP or validators between 200 s and 400 s | failed component | 60 |
| `EdgeCpu` | Edge hardware at high load | edge CPU slow-down 1, 4, 16, 32 | 60 |
| `CacheTradeoff` | Decision-cache TTL with and without pushed invalidation | TTL 1, 5, 30, 300, 3600 s | 110 |
| `CostCrypto` | Sensitivity to cryptographic costs | all CPU costs x0.5, x1, x2 | 45 |
| `CostForwarding` | Sensitivity to per-packet forwarding cost | 10, 50, 200 us | 45 |
| `Guards` | The edge's safety mechanisms: fail-closed staleness bound, session-table eviction | guard | 10 |

Total: 1,080 runs. `Smoke` is a one-run build check and is not used in the paper.

## Screenshots (OMNeT++ 6.0.3 Qtenv, unedited)

Each image is a full-screen capture of the running simulation, taken from run 0 of the configuration, with no editing. The status bar shows the configuration name, the simulated time and the next event.

| | |
|---|---|
| **Main** ![Main](docs/screenshots/campus_Main.png) | **Distance** ![Distance](docs/screenshots/campus_Distance.png) |
| **Scale** ![Scale](docs/screenshots/campus_Scale.png) | **CacheSize** ![CacheSize](docs/screenshots/campus_CacheSize.png) |
| **Popularity** ![Popularity](docs/screenshots/campus_Popularity.png) | **Revocation** ![Revocation](docs/screenshots/campus_Revocation.png) |
| **Loss** ![Loss](docs/screenshots/campus_Loss.png) | **Failure** ![Failure](docs/screenshots/campus_Failure.png) |
| **EdgeCpu** ![EdgeCpu](docs/screenshots/campus_EdgeCpu.png) | **CacheTradeoff** ![CacheTradeoff](docs/screenshots/campus_CacheTradeoff.png) |
| **CostCrypto** ![CostCrypto](docs/screenshots/campus_CostCrypto.png) | **CostForwarding** ![CostForwarding](docs/screenshots/campus_CostForwarding.png) |
| **Guards** ![Guards](docs/screenshots/campus_Guards.png) | |

## Requirements

| Component | Version |
|---|---|
| OMNeT++ | 6.0.3 |
| INET | 4.5 |
| Simu5G | 1.2.2 (linked by the shared build; the campus network itself is built only from the NDN modules in this repository) |
| OpenSSL | 3.x (`libssl`, `libcrypto`), plus `zlib` |
| Python | 3.10+ with pandas, numpy, scipy, matplotlib (analysis only) |

Expected layout:

```
omnetpp-6.0.3/
  <any folder>/
    inet4.5/
    simu5G/
    EdgeVC-NDN/        <- this repository
```

Set `OMNETPP_ROOT` if the repository is not two levels below the OMNeT++ root.

## Build and run

```bash
./build.sh                                   # message classes, then a release build of ./NDNPreEncryption
./run_campus.sh Main 0                       # one run in Cmdenv
./run_campus.sh Main 0 -u Qtenv              # the same run in the graphical runtime
JOBS=8 ./run_experiments.py Main Distance Scale CacheSize Popularity Revocation Loss Failure EdgeCpu CacheTradeoff CostCrypto CostForwarding Guards
```

Each run writes `simulations/campus/results/<Config>-<run>_summary.csv`; detailed configurations also write the per-request logs. `run_experiments.py` skips runs whose summary already exists.

Seeds are fixed per run number, so a rerun reproduces the published summary. Checked before release: `Main` run 0, rebuilt and rerun from this repository, matches every metric of the published summary. Three things differ, none of them a result:

- `decision_cpu_measured_mean` is the wall-clock time of the real OpenSSL call on the machine that runs the simulation. It is a diagnostic: simulated processing time comes from the calibrated cost table, and the column is not used in the paper.
- `itervars` of the published `Main` runs lacks the trailing `sf=false`, because the speculative-fetch arm (C-ABAC-par) was added to the configuration after those runs; the parameter is false for every earlier variant.
- New runs carry seven extra columns (`breakglass_scope_*`, `breakglass_unqualified_*`, `audits_rejected`) that the collector gained later; they are zero or `nan` in the campus scenario.

## Reproduce the paper's numbers, tables and figures

```bash
# unzip the Figshare archives at the repository root first (per-request logs are needed)
cd paper_analysis
python3 make_macros.py            # every number quoted in the paper -> out/numbers.tex
python3 tablesA.py                # tables -> out/
python3 figsA.py                  # result figures -> out/figs/
python3 figA_architecture.py out/fig_architecture.pdf
python3 figA_sequence.py out/fig_sequence.pdf
```

Checked before release: with the Figshare data in place, `numbers.tex` and the tables come out byte-identical to the manuscript's, and every result figure is pixel-identical.

## Data

The FHIR records in `fhir_corpus/extracted/` are the 10-patient sample bulk export distributed by the Synthea project (synthetic patients, no real health data).

## Citation

See `CITATION.cff`. Please cite the paper above once it is published.

## Author

Code and data: Muhammad Uzair, Department of Computer Science, COMSATS University Islamabad, Islamabad 45550, Pakistan. ORCID [0009-0002-4104-2680](https://orcid.org/0009-0002-4104-2680), muhammaduzairr69@gmail.com.

Co-author of the manuscript: Bassma G. Aldahlan, Department of Computer Science and Information Technology, Jubail Industrial College, Royal Commission for Jubail and Yanbu, Jubail 31961, Saudi Arabia.

## License

MIT, see `LICENSE`. The Synthea sample records in `fhir_corpus/` are distributed by the Synthea project under its own terms.
