"""Reproduce the five article data figures from the archived S1 observations."""
import argparse
from collections import defaultdict
import csv
import json
from math import sqrt
from pathlib import Path
from statistics import mean, median, stdev

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch, Rectangle
from matplotlib.ticker import PercentFormatter

INK="#223245"
PALE="#DDE5EC"
COLOR={"A":"#0072A9","V":"#B75318","T":"#147C68","A_EXEC":"#495766"}
MARK={"A":"o","V":"s","T":"^","A_EXEC":"D"}
STYLE={"A":"-","V":"--","T":":","A_EXEC":"-."}
NAME={"A":"A withdrawal","V":"V withdrawal","T":"T withdrawal","A_EXEC":"A execution"}
ORDER=("A","T","V","A_EXEC")
DPI=600
WIDTH=6.30

plt.rcParams.update({
    "font.family":"DejaVu Sans","font.size":8.5,"text.color":INK,"axes.labelcolor":INK,
    "axes.edgecolor":"#677789","xtick.color":INK,"ytick.color":INK,"axes.titleweight":"bold",
    "axes.titlesize":8.9,"axes.labelsize":8.7,"xtick.labelsize":8,"ytick.labelsize":8,
    "axes.linewidth":.68,"svg.fonttype":"path","svg.hashsalt":"AWQ final figures 2026",
    "mathtext.fontset":"dejavusans",
})

def read(root,path):
    with (root/path).open(newline="",encoding="utf-8") as f:return list(csv.DictReader(f))

def style(ax,grid=True):
    ax.spines[["right","top"]].set_visible(False)
    ax.tick_params(length=2.8,width=.65,pad=3)
    if grid:ax.grid(axis="y",color=PALE,lw=.58)
    ax.set_axisbelow(True)

def export(fig,folder,name):
    fig.savefig(folder/(name+".svg"),facecolor="white",metadata={"Date":None})
    fig.savefig(folder/(name+".png"),dpi=DPI,facecolor="white")
    plt.close(fig)

def handles(methods):
    return [Line2D([],[],label=NAME[m],color=COLOR[m],ls=STYLE[m],marker=MARK[m],
                   markersize=4,mfc="white",mew=.92,lw=1.35) for m in methods]

def label(ax,title):
    ax.set_title(title,loc="left",pad=6)

def boundary(root,out):
    raw=read(root,"extension/results/availability_grid.csv")
    fig,axes=plt.subplots(1,2,figsize=(WIDTH,3.48))
    fig.subplots_adjust(left=.12,right=.98,bottom=.245,top=.825,wspace=.24)
    for ax,n,f,letter in zip(axes,(4,7),(1,2),"ab"):
        points=defaultdict(set)
        for row in raw:
            if int(row["n"])!=n:continue
            x=int(row["offline"])-int(row["overlap"])
            y=int(row["prior_final"])
            points[x,y].add(int(row["observed"]))
            assert x+y==int(row["unavailable"])
        assert len(points)==(n+1)*(n+2)//2
        for (x,y),obs in points.items():
            assert obs=={int(x+y<=f)}
            yes=1 in obs
            ax.add_patch(Rectangle((x-.5,y-.5),1,1,fc=BLUE if yes else "#EDF1F5",ec="white",lw=.85))
            if yes:ax.plot(x,y,marker="o",mfc="white",mec="white",ms=2.9)
        xx=[-.5]; yy=[f+.5]
        for i in range(f+1):
            xx.extend((i+.5,i+.5))
            yy.extend((f+.5-i,f-.5-i))
        ax.plot(xx,yy,color=INK,lw=.95,solid_capstyle="butt")
        ax.set(xlim=(-.5,n+.5),ylim=(-.5,n+.5),aspect="equal",
               xticks=range(n+1),yticks=range(n+1))
        label(ax,f"({letter})  n = {n},  f = {f},  q = {2*f+1}")
        style(ax,False)
    axes[0].set_ylabel(r"Honest FINAL holders  $|H_F|$")
    fig.supxlabel(r"Offline witnesses outside $H_F$   $|U \setminus H_F|$",y=.055)
    fig.legend(handles=[Patch(fc=BLUE,label="Withdrawal certified"),Patch(fc="#EDF1F5",label="Withdrawal unavailable")],
               loc="upper center",bbox_to_anchor=(.54,.985),ncol=2,frameon=False)
    export(fig,out,"Figure_03_withdrawal_boundary")

def latency(root,out):
    samples=defaultdict(list)
    for row in read(root,"network/results/NET_LATENCY.csv"):
        assert row["status"]=="OK"
        samples[row["profile"],int(row["n"]),row["method"]].append(float(row["latency_ms"]))
    saved=json.loads((root/"network/results/NET_SUMMARY.json").read_text())["latency"]
    fig,axes=plt.subplots(1,3,figsize=(WIDTH,2.83))
    fig.subplots_adjust(left=.112,right=.983,bottom=.237,top=.75,wspace=.28)
    sizes=[4,7,10,13,16]
    for ax,profile,title,limit in zip(axes,["LAN","REGIONAL","WAN"],["(a)  LAN","(b)  Regional","(c)  WAN"],[40,65,310]):
        for method,dx in zip(ORDER,[-.24,-.08,.08,.24]):
            vals=[];p95=[]
            for n in sizes:
                a=sorted(samples[profile,n,method])
                mid=median(a); tail=a[int(.95*(len(a)-1))]
                assert abs(mid-saved[f"{profile}_n{n}"][method]["median_ms"])<=0.000500001
                assert abs(tail-saved[f"{profile}_n{n}"][method]["p95_ms"])<=0.000500001
                vals.append(mid);p95.append(tail)
            xs=[n+dx for n in sizes]
            ax.plot(xs,vals,color=COLOR[method],ls=STYLE[method],marker=MARK[method],
                    ms=3.8,mfc="white",mew=.9,lw=1.25,zorder=4)
            if method in ("A","V"):
                ax.errorbar(xs,vals,yerr=[[0]*5,[tail-mid for mid,tail in zip(vals,p95)]],
                            fmt="none",ecolor=COLOR[method],elinewidth=.95,capsize=2,zorder=3)
        ax.set(xticks=sizes,xlim=(3,17),ylim=(0,limit))
        label(ax,title);style(ax)
    axes[0].set_ylabel("Time to verified certificate (ms)")
    fig.supxlabel("Number of witnesses",y=.052)
    fig.legend(handles=handles(ORDER)+[Line2D([],[],color=INK,marker="|",ms=10,ls="none",label="95th percentile")],
               ncol=5,loc="upper center",bbox_to_anchor=(.535,.979),frameon=False,
               handlelength=1.52,columnspacing=1.06,fontsize=8)
    export(fig,out,"Figure_05_latency")

def throughput(root,out):
    runs=defaultdict(dict)
    for row in read(root,"network/results/NET_THROUGHPUT.csv"):
        key=(int(row["n"]),int(row["concurrency"]),row["method"])
        index=int(row["run"])
        assert index not in runs[key]
        runs[key][index]=float(row["per_second"])
    saved={(v["n"],v["concurrency"],v["method"]):v
           for v in json.loads((root/"network/results/NET_SUMMARY.json").read_text())["throughput"]}
    rows=[]
    fig,axes=plt.subplots(1,2,figsize=(WIDTH,2.84),sharey=True)
    fig.subplots_adjust(left=.115,right=.98,bottom=.218,top=.76,wspace=.18)
    for ax,n,letter in zip(axes,(4,7),"ab"):
        for m,dx in zip(ORDER[:3],(-.20,0,.20)):
            xpos=[];ys=[];errs=[]
            for i,workers in enumerate((1,4,16)):
                vals=[v for _,v in sorted(runs[n,workers,m].items())]
                assert len(vals)==5
                y=mean(vals); half=2.776*stdev(vals)/sqrt(5)
                ref=saved[n,workers,m]
                assert all(abs(x-y)<.00501 for x,y in zip((y,y-half,y+half),[ref["per_second_mean"],*ref["per_second_ci95"]]))
                rows.append([n,workers,m,5,f"{y:.6f}",f"{y-half:.6f}",f"{y+half:.6f}"])
                ax.scatter([i+dx+a for a in (-.06,-.03,0,.03,.06)],vals,s=6.3,
                           color=COLOR[m],alpha=.55,lw=0,zorder=3)
                xpos.append(i+dx);ys.append(y);errs.append(half)
            ax.errorbar(xpos,ys,yerr=errs,color=COLOR[m],ls=STYLE[m],marker=MARK[m],mfc="white",
                        ms=4.25,mew=.92,lw=1.25,elinewidth=.95,capsize=2.6,zorder=4)
        ax.set(xticks=[0,1,2],xticklabels=["1","4","16"],xlim=(-.42,2.42),
               ylim=(0,660),yticks=range(0,601,150))
        label(ax,f"({letter})  n = {n}");style(ax)
    axes[0].set_ylabel("Certified withdrawals per second")
    fig.supxlabel("Concurrent collectors",y=.052)
    fig.legend(handles=handles(ORDER[:3]),ncol=3,loc="upper center",bbox_to_anchor=(.55,.988),frameon=False)
    with (out/"FIGURE_06_INTERVALS.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f,lineterminator="\n")
        w.writerow(("n","concurrency","method","runs","mean_per_s","ci_low","ci_high"))
        w.writerows(rows)
    export(fig,out,"Figure_06_throughput")

def race(root, out):
    """Plot the nominal, no-crash WAN transition windows from the archived sweep."""
    profiles = (
        ("WAN-split", "Independent delivery · split WAN", (-40, 200), range(-40, 201, 40)),
        ("WAN-bank-near", "Independent delivery · bank near", (-100, 40), [-100, -75, -50, -25, 0, 25]),
        ("WAN-sequenced", "Sequenced delivery · WAN", (-40, 160), range(-40, 161, 40)),
    )
    profile_keys = {p[0] for p in profiles}
    samples = defaultdict(dict)
    for row in read(root, "race/results/RACE_SWEEP.csv"):
        profile, n, variant = row["profile"], int(row["n"]), row["variant"]
        if profile not in profile_keys or n not in (4, 7) or variant not in ("A", "V"):
            continue
        if int(row["offline"]) or float(row["service_scale"]) != 1:
            continue
        offset = float(row["delta_ms"])
        key = profile, n, variant
        assert int(row["trials"]) == 5000 and offset not in samples[key]
        samples[key][offset] = row

    curves = (
        ("A", "p_withdrawn", COLOR["A"], "-", "A withdrawal"),
        ("V", "p_withdrawn", COLOR["V"], (0, (4, 2)), "V withdrawal"),
        ("A", "p_stalled", "#253247", (0, (1, 1.6)), "A permanent stall"),
    )
    with plt.rc_context({"font.size": 9.7, "xtick.labelsize": 9, "ytick.labelsize": 9}):
        fig = plt.figure(figsize=(6.22, 5.20), facecolor="white")
        # Each profile has a shared heading, with committee sizes aligned across rows.
        gs = fig.add_gridspec(6, 2, height_ratios=[.24, 1, .24, 1, .24, 1],
                              left=.133, right=.978, bottom=.118, top=.861,
                              wspace=.14, hspace=.50)
        handles = [Line2D([], [], color=color, ls=dash, lw=2, label=title)
                   for _, _, color, dash, title in curves]
        fig.legend(handles=handles, ncol=3, loc="upper center", bbox_to_anchor=(.53, .992),
                   frameon=False, fontsize=9.7, columnspacing=1.5, handlelength=2.45)
        for j, n in enumerate((4, 7)):
            position = gs[1, j].get_position(fig)
            fig.text(position.x0 + position.width / 2, .89, f"{n} witnesses",
                     ha="center", fontsize=10.8, fontweight="bold")

        for i, (profile, title, limits, ticks) in enumerate(profiles):
            heading = fig.add_subplot(gs[2 * i, :])
            heading.set_axis_off()
            heading.text(0, .15, title, fontsize=9.7, fontweight="bold", va="center")
            for j, n in enumerate((4, 7)):
                ax = fig.add_subplot(gs[2 * i + 1, j])
                style(ax, False)
                ax.set(xlim=limits, xticks=ticks, ylim=(-.06, 1.065), yticks=[0, .5, 1])
                ax.axhline(.5, color="#BCC5CF", lw=.75)
                ax.axvline(0, color="#9CA8B6", lw=.75)
                ax.yaxis.set_major_formatter(PercentFormatter(1, decimals=0))
                ax.tick_params(axis="y", labelleft=(j == 0))
                if j == 1:
                    ax.spines["left"].set_color("#A0ADBB")
                for z, (variant, field, color, dash, _) in enumerate(curves, start=4):
                    observations = samples[profile, n, variant]
                    offsets = sorted(observations)
                    assert limits[0] in observations and limits[1] in observations
                    ax.plot(offsets, [float(observations[x][field]) for x in offsets],
                            color=color, ls=dash, lw=1.9, zorder=z,
                            solid_capstyle="round", dash_capstyle="round")
                ax.text(.98, .88, "abcdef"[2*i+j], transform=ax.transAxes, va="top",
                        ha="right", fontsize=8.8, fontweight="bold", color="#536478")
                if profile == "WAN-split" and n == 7:
                    observations = samples[profile, n, "A"]
                    x = max(observations, key=lambda k: float(observations[k]["p_stalled"]))
                    probability = float(observations[x]["p_stalled"])
                    assert (x, probability) == (120, .9858)
                    ax.scatter(x, probability, color=INK, edgecolors="white",
                               linewidths=.5, s=17, zorder=9)
                    ax.annotate(f"{probability:.2%}", xy=(x, probability),
                                xytext=(195, 1.18), ha="right", va="center",
                                fontsize=9.4, fontweight="bold",
                                arrowprops={"arrowstyle":"-", "color":INK, "lw":.75,
                                            "connectionstyle": "angle,angleA=180,angleB=90,rad=2"},
                                zorder=10)
        fig.supxlabel("Withdrawal submission offset, Δ (ms)", x=.55, y=.028, fontsize=10)
        fig.supylabel("Share of trials", x=.027, y=.49, fontsize=10)
        export(fig, out, "Figure_07_race_outcomes")

def scaling(root,out):
    data=defaultdict(list)
    for row in read(root,"scaling/results/SCALING.csv"):data[row["method"]].append(row)
    fig,axes=plt.subplots(1,2,figsize=(WIDTH,2.76))
    fig.subplots_adjust(left=.104,right=.979,bottom=.22,top=.755,wspace=.32)
    for ax,field,scale,title,ylabel in [
        (axes[0],"certificate_bytes",1000,"(a)  Serialized size","Certificate size (kB)"),
        (axes[1],"verify_median_ms",1,"(b)  Offline verification","Median verification time (ms)")]:
        for m in ORDER:
            a=sorted(data[m],key=lambda z:int(z["n"]))
            assert [int(v["n"]) for v in a]==list(range(4,32,3))
            ax.plot([int(v["n"]) for v in a],[float(v[field])/scale for v in a],
                    color=COLOR[m],ls=STYLE[m],marker=MARK[m],ms=3.8,mfc="white",mew=.88,lw=1.2)
        label(ax,title);style(ax)
        ax.set(ylabel=ylabel,xticks=list(range(4,32,3)),xlim=(2.8,32.2),ylim=(0,6.2))
    fig.supxlabel("Number of witnesses",y=.054)
    fig.legend(handles=handles(ORDER),ncol=4,loc="upper center",bbox_to_anchor=(.54,.984),frameon=False)
    export(fig,out,"Figure_08_certificate_scaling")

BLUE="#176394"
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_root",type=Path)
    parser.add_argument("out",type=Path)
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    for plot in (boundary,latency,throughput,race,scaling):plot(args.archive_root,args.out)
