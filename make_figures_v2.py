"""Figures for the revised manuscript (Figures 3-7) from the archived CSV results.

Figure 3  witness state machine of variant A (Graphviz, if `dot` is installed)
Figure 4  race outcomes versus withdrawal offset (race/results/RACE_SWEEP.csv)
Figure 5  networked latency versus committee size (network/results/NET_LATENCY.csv)
Figure 6  closed-loop throughput (network/results/NET_THROUGHPUT.csv)
Figure 7  certificate size and offline verification cost (scaling/results/SCALING.csv)
"""
from __future__ import annotations

import argparse
import csv
import shutil
import statistics
import subprocess
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent
DATA = None   # None: archived results (<stage>/results/<file>); else a reproduce.py output directory


def res(stage, name):
    return (ROOT / stage / 'results' / name) if DATA is None else (DATA / stage / name)

# Validated categorical palette (light surface), fixed entity -> colour mapping.
SURFACE = '#ffffff'
INK, INK2, GRID = '#0b0b0b', '#52514e', '#e4e3df'
COL = {'A': '#2a78d6', 'V': '#eb6834', 'T': '#1baf7a', 'A_EXEC': '#eda100'}
MARK = {'A': 'o', 'V': 's', 'T': '^', 'A_EXEC': 'D'}
LS = {'A': '-', 'V': '--', 'T': ':', 'A_EXEC': '-.'}
LABEL = {'A': 'A withdrawal (FENCE)', 'V': 'V withdrawal (PREPARE+FINAL)',
         'T': 'T one-phase terminal', 'A_EXEC': 'A execution (PREPARE+FINAL)'}

plt.rcParams.update({
    'font.family': 'DejaVu Sans', 'font.size': 9, 'axes.edgecolor': GRID, 'axes.linewidth': 0.8,
    'axes.labelcolor': INK2, 'xtick.color': INK2, 'ytick.color': INK2, 'axes.titlecolor': INK,
    'axes.titlesize': 9.5, 'axes.grid': True, 'grid.color': GRID, 'grid.linewidth': 0.6,
    'grid.linestyle': '-', 'lines.linewidth': 1.6, 'lines.solid_capstyle': 'round',
    'figure.facecolor': SURFACE, 'axes.facecolor': SURFACE, 'legend.frameon': False,
    'legend.fontsize': 8.5, 'savefig.dpi': 300})


def rows(path):
    with open(path, newline='', encoding='utf-8') as fh:
        return list(csv.DictReader(fh))


def tidy(ax):
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)


def fig_states(out):
    dot = shutil.which('dot')
    if not dot:
        print('graphviz not found: skipping state-machine figure')
        return
    src = r'''digraph G {
  rankdir=LR; bgcolor="white"; pad=0.2; nodesep=0.45; ranksep=0.7;
  node [shape=box, style="rounded,filled", fontname="DejaVu Sans", fontsize=11, penwidth=1.4, margin="0.18,0.10"];
  edge [fontname="DejaVu Sans", fontsize=9.5, color="#52514e", fontcolor="#0b0b0b", penwidth=1.2, arrowsize=0.7];
  S0 [label="No vote", fillcolor="#f4f4f2", color="#52514e"];
  P  [label="PREPARE(C)\n(provisional)", fillcolor="#e9f0fa", color="#1f5f99"];
  F  [label="FINAL(C)\n(terminal)", fillcolor="#d6e4f7", color="#1f5f99"];
  X  [label="FENCE\n(terminal)", fillcolor="#e1f2ee", color="#16725f"];
  PX [label="PREPARE(C) + FENCE\n(terminal)", fillcolor="#e1f2ee", color="#16725f"];
  S0 -> P  [label="valid approval +\nbank request"];
  P  -> F  [label="PREPARE certificate,\nno FENCE"];
  S0 -> X  [label="payer withdrawal"];
  P  -> PX [label="payer withdrawal\n(no FINAL yet)"];
  F  -> F  [label="refuses FENCE", style=dashed];
  X  -> X  [label="refuses PREPARE(C), FINAL(C)", style=dashed];
  PX -> PX [label="refuses FINAL(C)", style=dashed];
  {rank=same; P; X}
}'''
    p = out / 'fig3_states.dot'
    p.write_text(src)
    subprocess.run([dot, '-Tpng', '-Gdpi=300', str(p), '-o', str(out / 'fig3_states.png')], check=True)
    p.unlink()


def fig_race(out):
    data = [r for r in rows(res('race', 'RACE_SWEEP.csv')) if r['offline'] == '0'
            and float(r.get('service_scale', 1.0) or 1.0) == 1.0]
    panels = [('LAN', 'LAN, separate'), ('WAN-split', 'WAN, split'),
              ('WAN-payer-near', 'WAN, payer near'), ('WAN-bank-near', 'WAN, bank near'),
              ('WAN-sequenced', 'WAN, sequenced')]
    fig, axes = plt.subplots(2, 5, figsize=(9.0, 4.3), sharey=True)
    for r_i, f in enumerate(('1', '2')):
        for c_i, (prof, title) in enumerate(panels):
            ax = axes[r_i][c_i]
            tidy(ax)
            sub = lambda v: sorted((r for r in data if r['f'] == f and r['profile'] == prof and r['variant'] == v),
                                   key=lambda r: float(r['delta_ms']))
            a, v = sub('A'), sub('V')
            x = [float(r['delta_ms']) for r in a]
            ax.plot(x, [float(r['p_withdrawn']) for r in a], color=COL['A'], ls='-', label='A: withdrawal certified')
            ax.plot(x, [float(r['p_stalled']) for r in a], color=COL['T'], ls=':', lw=1.9,
                    label='A: permanent stall')
            ax.plot([float(r['delta_ms']) for r in v], [float(r['p_withdrawn']) for r in v],
                    color=COL['V'], ls='--', label='V: withdrawal certified')
            ax.set_ylim(-0.03, 1.03)
            if r_i == 0:
                ax.set_title(title, fontsize=8.5)
            if c_i == 0:
                ax.set_ylabel(f'n = {3 * int(f) + 1}\nprobability')
            if r_i == 1:
                ax.set_xlabel('offset Δ (ms)')
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc='lower center', ncol=3, bbox_to_anchor=(0.5, -0.01))
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(out / 'fig4_race.png')
    plt.close(fig)


def fig_latency(out):
    data = rows(res('network', 'NET_LATENCY.csv'))
    profs = [p for p in ('LAN', 'REGIONAL', 'WAN') if any(r['profile'] == p for r in data)]
    fig, axes = plt.subplots(1, len(profs), figsize=(7.2, 3.0))
    for ax, prof in zip(axes, profs):
        tidy(ax)
        for m in ('V', 'A_EXEC', 'T', 'A'):
            pts = defaultdict(list)
            for r in data:
                if r['profile'] == prof and r['method'] == m:
                    pts[int(r['n'])].append(float(r['latency_ms']))
            ns = sorted(pts)
            med = [statistics.median(pts[n]) for n in ns]
            p95 = [sorted(pts[n])[int(0.95 * (len(pts[n]) - 1))] for n in ns]
            ax.plot(ns, med, color=COL[m], ls=LS[m], marker=MARK[m], ms=4.5, label=LABEL[m],
                    markeredgecolor=SURFACE, markeredgewidth=0.8)
            ax.vlines(ns, med, p95, color=COL[m], lw=0.9, alpha=0.8)
        ax.set_title({'LAN': 'LAN (loopback)', 'REGIONAL': 'Regional (1-10 ms one-way)',
                      'WAN': 'WAN (5-80 ms one-way)'}[prof])
        ax.set_xlabel('witnesses n')
        ax.set_xticks(sorted({int(r['n']) for r in data}))
        ax.set_ylim(bottom=0)
    axes[0].set_ylabel('latency to verified certificate (ms)')
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc='lower center', ncol=2, bbox_to_anchor=(0.5, -0.02), fontsize=8)
    fig.tight_layout(rect=(0, 0.16, 1, 1))
    fig.savefig(out / 'fig5_latency.png')
    plt.close(fig)


def fig_throughput(out):
    p = res('network', 'NET_THROUGHPUT.csv')
    if not p.exists():
        return
    data = rows(p)
    ns = sorted({int(r['n']) for r in data})
    fig, axes = plt.subplots(1, len(ns), figsize=(5.6, 2.6), sharey=True)
    for ax, n in zip(axes, ns):
        tidy(ax)
        for m in ('V', 'T', 'A'):
            concs = sorted({int(r['concurrency']) for r in data})
            mean, lo, hi = [], [], []
            for c in concs:
                v = [float(r['per_second']) for r in data if int(r['n']) == n and r['method'] == m
                     and int(r['concurrency']) == c]
                mu = statistics.mean(v)
                mean.append(mu)
                lo.append(min(v))
                hi.append(max(v))
            ax.plot(concs, mean, color=COL[m], ls=LS[m], marker=MARK[m], ms=4.5, label=LABEL[m],
                    markeredgecolor=SURFACE, markeredgewidth=0.8)
            ax.vlines(concs, lo, hi, color=COL[m], lw=0.9, alpha=0.8)
        ax.set_xscale('log', base=2)
        ax.set_xticks([1, 4, 16])
        ax.set_xticklabels(['1', '4', '16'])
        ax.set_title(f'n = {n}')
        ax.set_xlabel('concurrent collectors')
        ax.set_ylim(bottom=0)
    axes[0].set_ylabel('certified withdrawals / s')
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc='lower center', ncol=3, bbox_to_anchor=(0.5, -0.02), fontsize=8)
    fig.tight_layout(rect=(0, 0.12, 1, 1))
    fig.savefig(out / 'fig6_throughput.png')
    plt.close(fig)


def fig_scaling(out):
    data = rows(res('scaling', 'SCALING.csv'))
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.0))
    for ax, col, lab in ((axes[0], 'certificate_bytes', 'certificate size (kB)'),
                         (axes[1], 'verify_median_ms', 'offline verification (ms)')):
        tidy(ax)
        for m in ('V', 'A_EXEC', 'T', 'A'):
            sub = sorted((r for r in data if r['method'] == m), key=lambda r: int(r['n']))
            y = [float(r[col]) / (1000.0 if col == 'certificate_bytes' else 1.0) for r in sub]
            ax.plot([int(r['n']) for r in sub], y, color=COL[m], ls=LS[m], marker=MARK[m], ms=4,
                    label=LABEL[m], markeredgecolor=SURFACE, markeredgewidth=0.8)
        ax.set_xlabel('witnesses n')
        ax.set_ylabel(lab)
        ax.set_ylim(bottom=0)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc='lower center', ncol=2, bbox_to_anchor=(0.5, -0.02), fontsize=8)
    fig.tight_layout(rect=(0, 0.16, 1, 1))
    fig.savefig(out / 'fig7_scaling.png')
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'figures')
    ap.add_argument('--data', type=Path, default=None,
                    help='reproduce.py output directory (default: archived results)')
    a = ap.parse_args()
    global DATA
    DATA = a.data
    a.out.mkdir(parents=True, exist_ok=True)
    fig_states(a.out)
    fig_race(a.out)
    if res('network', 'NET_LATENCY.csv').exists():
        fig_latency(a.out)
        fig_throughput(a.out)
    if res('scaling', 'SCALING.csv').exists():
        fig_scaling(a.out)


if __name__ == '__main__':
    main()
