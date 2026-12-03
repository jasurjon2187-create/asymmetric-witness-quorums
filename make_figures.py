"""Recreate both article figures from the model and the signed grid."""
import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle

ROOT = Path(__file__).resolve().parent
INK = "#182332"
BLUE = "#205781"
TEAL = "#116D65"
GREY = "#525F71"


def protocol(output):
    fig, ax = plt.subplots(figsize=(8.0, 2.38))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set(xlim=(0, 10.5), ylim=(0, 3.2))
    ax.axis("off")

    def box(x, y, w, label, color, face):
        ax.add_patch(FancyBboxPatch((x, y), w, .74,
            boxstyle="round,pad=0.04,rounding_size=0.09",
            facecolor=face, edgecolor=color, linewidth=1.05))
        ax.text(x+w/2, y+.37, label, ha="center", va="center",
                color=INK, fontsize=9.4, linespacing=1.25)

    def arrow(start, end, color):
        ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=11,
                                    linewidth=1.1, color=color))

    ax.text(.11, 2.98, "EXECUTION", fontsize=9.2, fontweight="bold", color=BLUE, va="top")
    ax.text(.11, 1.40, "WITHDRAWAL", fontsize=9.2, fontweight="bold", color=TEAL, va="top")
    box(.11, 1.92, 2.20, "Payer APPROVE\nBank COMMIT", BLUE, "#EAF2F8")
    box(.11, .30, 2.20, "Payer REVOKE", TEAL, "#E5F3EF")
    box(3.01, 1.92, 1.83, "PREPARE quorum", BLUE, "#EAF2F8")
    box(5.53, 1.92, 1.92, "FINAL quorum", BLUE, "#EAF2F8")
    box(5.53, .30, 1.92, "FENCE quorum", TEAL, "#E5F3EF")
    box(8.28, 1.12, 2.04, "Certificate verifier\nand local ledger", GREY, "#EFF1F5")
    arrow((2.37,2.29),(2.96,2.29),BLUE)
    arrow((4.90,2.29),(5.47,2.29),BLUE)
    arrow((2.37,.67),(5.47,.67),TEAL)
    arrow((7.51,2.24),(8.23,1.71),BLUE)
    arrow((7.51,.71),(8.23,1.27),TEAL)
    ax.plot([6.49,6.49],[1.11,1.85], linestyle=":", linewidth=1.5, color=GREY)
    ax.text(6.58,1.48,"Mutually exclusive\nterminal votes", fontsize=8.6,
            color=GREY, va="center", bbox=dict(facecolor="white", edgecolor="none", pad=1.5))
    fig.savefig(output / "protocol.png", dpi=320, facecolor="white")
    plt.close(fig)


def grid(output, source):
    with source.open(encoding="utf-8", newline="") as fh:
        observations = list(csv.DictReader(fh))
    fig, axes = plt.subplots(1, 2, figsize=(7.8, 3.75))
    for f, ax in zip((1, 2), axes):
        n = 3*f+1
        cells = {}
        for row in observations:
            if int(row["f"]) == f:
                k = int(row["prior_final"])
                extra_offline = int(row["offline"]) - int(row["overlap"])
                cells.setdefault((extra_offline,k), set()).add(int(row["observed"]))
        for x in range(n+1):
            for y in range(n+1):
                outcomes = cells.get((x,y), set())
                if not outcomes:
                    continue
                assert len(outcomes) == 1
                accepted = 1 in outcomes
                fill = "#226D63" if accepted else "#E5E8ED"
                ax.add_patch(Rectangle((x-.5,y-.5),1,1,facecolor=fill,edgecolor="white",lw=1))
                if accepted:
                    ax.text(x,y,"+",ha="center",va="center",color="white",fontweight="bold",fontsize=9)
        ax.set(xlim=(-.5,n+.5),ylim=(-.5,n+.5),xticks=range(n+1),yticks=range(n+1),
               title=f"{n} witnesses  |  threshold {2*f+1}")
        ax.set_xlabel("Offline without prior FINAL", fontsize=9)
        ax.set_ylabel("Prior FINAL votes", fontsize=9)
        ax.set_aspect("equal")
        ax.tick_params(length=2, labelsize=8, colors=INK)
        for spine in ax.spines.values():
            spine.set_visible(False)
    fig.text(.5,.035,"+ FENCE certified       Gray  No FENCE certificate",ha="center",color=INK,fontsize=9)
    fig.subplots_adjust(left=.105,right=.97,top=.88,bottom=.22,wspace=.45)
    fig.savefig(output / "availability.png", dpi=320, facecolor="white")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "reproduced" / "figures")
    parser.add_argument("--grid", type=Path, default=ROOT / "extension" / "results" / "availability_grid.csv")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    protocol(args.out)
    grid(args.out, args.grid)


if __name__ == "__main__":
    main()
