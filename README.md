# Asymmetric Witness Quorums for Revocable Payment Authorization

Replication code and synthetic experiment data for the illustrated manuscript *Asymmetric Witness Quorums for Revocable Payment Authorization: Accountable Certificate Exclusion and the Withdrawal–Termination Trade-off*. The package contains the witness protocol, a networked prototype, model checking, a race simulator and a certificate-gated SQLite ledger. The experiments generate test Ed25519 keys at runtime or derive them from public labels.

## Figures in the illustrated manuscript

| Figure | Subject | Inputs |
| --- | --- | --- |
| 1 | Authorization paths | Section 4, Algorithm 1 and the prototype |
| 2 | Witness states | Section 4.2 and the prototype |
| 3 | Withdrawal boundary | extension/results/availability_grid.csv |
| 4 | Independent and sequenced schedules | Section 5.4, Theorem 3 and Proposition 3 |
| 5 | Latency | network/results/NET_LATENCY.csv and NET_SUMMARY.json |
| 6 | Throughput | network/results/NET_THROUGHPUT.csv and NET_SUMMARY.json |
| 7 | Withdrawal and permanent stalls | race/results/RACE_SWEEP.csv |
| 8 | Certificate scaling | scaling/results/SCALING.csv |

The final_figures directory includes all eight SVG sources and editable draw.io models for Figures 1, 2 and 4. Diagrams were drawn to reflect the formal rules. The measurements in Figures 3 and 5–8 come from the archived results. Figure 7 plots the transition windows in three WAN profiles directly from the archived nominal, no-crash simulations using Matplotlib. In the split-WAN profile with seven witnesses, the annotated permanent-stall peak is 4,929 of 5,000 trials at +120 ms. Table 7 covers all seven profiles and RACE_SWEEP.csv contains every tested offset. The plot omits the separate equal-time reversal control discussed in Section 8.4. Reproduce that control with final_materials/tie_order.py.

From the archive root, the following commands regenerate the figure sources with Python, Matplotlib and Inkscape installed.

```sh
python final_figures/draw_schematics.py rendered_figures
python final_figures/plot_figures.py . rendered_figures
for diagram in rendered_figures/Figure_0[124]*.svg; do
  inkscape "$diagram" --export-dpi=600 --export-filename="${diagram%.svg}.png"
done
```

## Data and code for the final manuscript

| Article material | Archived files | Entry point |
| --- | --- | --- |
| Table 4 and Table B1, abstract exploration | `verification/results/MODEL_CHECK.json` | `verification/model_check.py` |
| Table B2, implementation agreement | `verification/results/IMPL_CHECK.json`, `verification/results/IMPL_CHECK_ROLLBACK.json` | `verification/impl_check.py`, `verification/impl_check_rollback.py` |
| Table B3, paired withdrawal schedules | `protocol/results/XXXII_SCENARIOS.csv` | `protocol/src/xxxii_experiment.py` |
| Tables 5 and A2 and Figure 5, latency | `network/results/NET_LATENCY.csv`, `network/results/NET_SUMMARY.json` | `network/src/net_bench.py`, `final_figures/plot_figures.py` |
| Table 6 and Figure 6, throughput | `network/results/NET_THROUGHPUT.csv`, `final_figures/FIGURE_06_INTERVALS.csv` | `network/src/net_bench.py`, `final_figures/plot_figures.py` |
| Table 7 and Figure 7, race outcomes | `race/results/RACE_SWEEP.csv`, `race/results/RACE_SUMMARY.json` | `race/race_des.py`, `final_figures/plot_figures.py` |
| Section 8.4, equal-time control | `final_materials/TIE_ORDER.csv` | `final_materials/tie_order.py` |
| Table 8, accountability | `forensics/results/FORENSICS_SUMMARY.json`, `forensics/results/FORENSICS_RESULTS.json` | `forensics/src/forensics_experiment.py` |
| Table A1 and Figure 8, committee scaling | `scaling/results/SCALING.csv` | `scaling/scale_bench.py`, `final_figures/plot_figures.py` |
| Tables A3 and A4, race sensitivity and service-time calibration | `race/results/RACE_SWEEP.csv`, `race/results/SERVICE_CALIBRATION.csv` | `race/race_des.py`, `race/calibrate_service_times.py` |
| Tables B4 and B5, local timing and ledger storage | `protocol/results/XXXII_TIMINGS.csv`, `ledger/results/XXXIII_SIZES.csv` | `protocol/src/xxxii_experiment.py`, `ledger/src/xxxiii_experiments.py` |

The Figure 6 script plots all five observed rates for each method, committee size and concurrency setting. It writes the arithmetic means and two-sided 95% t-intervals to `FIGURE_06_INTERVALS.csv` in the output directory.

To rerun the equal-time scheduling control and the four archived view-change tests, run these commands after installing the dependencies.

```sh
python final_materials/tie_order.py --out reproduced/TIE_ORDER.csv
python -m unittest discover -s verification/tests -p test_v_liveness_limits.py
```

The scheduling control compares two insertion orders for execution and withdrawal at zero offset. Both conditions use the symmetric variant V, seven witnesses, a quorum of five, the sequenced WAN placement, no crashes and the same random seed. The CSV records 5,000 trials per condition.

Implementation identifiers are T (`B2_ONE_PHASE`), V (`B0_TWO_PHASE`) and A (`N1_FENCE`). The paired withdrawal-schedule CSV uses `baseline` for V and `fence` for A. `CHANGES.md` records the revision history. `summarize_paper.py` reports selected tables using the revision 4 numbering. The `make_figures.py` and `make_figures_v2.py` scripts are entry points used by `reproduce.py` to regenerate revision 4 figures. Use `final_figures/` for the illustrated manuscript.

## Run on Linux or WSL

Python 3.12 or 3.13 is recommended. Graphviz (`dot`) is optional and only draws the state-machine figure.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python reproduce.py --out /tmp/wq-repro                    # all deterministic stages (~30 min on 2 vCPUs)
python reproduce.py --out /tmp/wq-repro --network quick    # plus a short networked smoke run
python reproduce.py --out /tmp/wq-repro --revision-only    # only the stages added in the revision
```

For the Windows-native subset in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe reproduce.py --extension-only
```

The script runs every unit suite and experiment, writes into the output directory, and compares regenerated CSV and JSON records with the archived results. Timing values are never compared for equality: local environment, SQLite build and machine load affect absolute times. For timing outputs the script checks the measurement design and the direction of each comparison. Model-checking run times are stripped before comparison. The full networked benchmark (`--network full`, about 40 minutes) starts up to 48 witness processes on loopback.

Verify the distributed snapshot with `sha256sum -c SHA256SUMS.txt`.

## Environment note

`requirements.txt` pins `cryptography==50.0.2`, the version of the original package. The revision's results were produced with `cryptography` 50.0.1, which was the version installed in the measurement environment; the APIs used are identical. The recorded provenance of each stage is kept as measured and is not rewritten to the pinned version.

## Provenance and scope

The original stage archives (XXXI split recovery, XXXII asymmetric protocol, XXXIII ledger) keep their `PROVENANCE.json` files; their timings were recorded with Python 3.13.5, `cryptography` 46.0.4 and SQLite 3.46.1. The revision's results were produced with Python 3.13.18, `cryptography` 50.0.1 and SQLite 3.53.1 on a two-vCPU Linux VM (`revision_PROVENANCE.json`). The artefact models one fixed witness policy per transaction and one SQLite ledger. It is research software, not deployable banking software.
