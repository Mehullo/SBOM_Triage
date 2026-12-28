"""Draw the report charts that depend on model scores, straight from the saved results."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "outputs" / "charts" / "report"
NAVY, RED, GREY, TEAL, PALE = "#1B365D", "#B5473A", "#9AA5B5", "#2A7F7C", "#E3E7ED"
plt.rcParams.update({"font.family": "serif", "font.serif": ["Georgia", "DejaVu Serif"], "font.size": 12})
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False})

ORR = {r["source_file"]: r for r in json.loads((REPO / "outputs/orr_summary.json").read_text(encoding="utf-8"))}
ORANGE, MIST, INK = "#D9763F", "#D5DAE1", "#333333"
CHECK = json.loads((REPO / "outputs/robustness_check.json").read_text(encoding="utf-8"))
KEV = json.loads((REPO / "outputs/sensitivity_sweep.json").read_text(encoding="utf-8"))


def score(key: str) -> dict:
    return ORR[f"outputs/v3/checklists_{key}.jsonl"]


def bars(ax, labels, values, title, colours, texts=None, top=None) -> None:
    drawn = ax.bar(labels, values, color=colours, width=0.6)
    ax.bar_label(drawn, labels=texts or [str(v) for v in values], fontweight="bold", padding=3)
    ax.set_title(title, color=NAVY, fontweight="bold")
    ax.set_ylim(0, top or max(values) * 1.2)


def save(fig, name: str) -> None:
    fig.savefig(OUT / name, dpi=200, bbox_inches="tight")
    plt.close(fig)


def map_vs_nomap() -> None:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    without = [ORR["outputs/checklists_nograph.jsonl"], ORR["outputs/checklists_qwen38_27b_nograph.jsonl"]]
    withmap = [score("llama32_3b"), score("qwen38_27b")]
    for ax, name, a, b in zip(axes, ("Llama 3B", "Qwen 27B"), without, withmap):
        pair = [a["gate_exact_field_grounding"], b["gate_exact_field_grounding"]]
        bars(ax, ["Without the\nlocal map", "With the\nlocal map"], pair, f"{name}: every fact correct (of 15)",
             [RED, NAVY], [f"{v} of 15" for v in pair], 18)
    fig.tight_layout()
    save(fig, "map_vs_nomap.png")


def model_comparison() -> None:
    models = [("llama32_3b", "3B\n(Llama)"), ("gemma4", "4B\n(Gemma)"), ("qwen35_9b", "9B\n(Qwen)"),
              ("qwen38_27b", "27B\n(Qwen)"), ("gptoss120b", "120B\n(gpt-oss)")]
    names = [n for _, n in models]
    rows = [score(k) for k, _ in models]
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.3))
    for ax, field, title in (
        (axes[0], "gate_exact_field_grounding", "Every fact correct (of 15)"),
        (axes[1], "gate_zero_prose_flags", "Clear wording (of 15)"),
        (axes[2], "operator_ready_count", "Passes all four checks (of 15)"),
    ):
        bars(ax, names, [r[field] for r in rows], title, [NAVY, GREY, GREY, GREY, GREY], top=18)
    fig.text(0.5, -0.03, "B = billions of internal settings (a measure of AI model size). Navy = the small offline model I chose.",
             ha="center", color="#555555")
    fig.tight_layout()
    save(fig, "model_comparison.png")


def gap_to_gold(key: str, model: str, filename: str) -> None:
    r = score(key)
    kev = next(x for x in KEV["grid_results"] if x["gamma"] == 0.85 and x["alpha"] == 0.15)
    exploit = 100 * kev["kev_ndcg_at_10"]
    rows = [
        ("Test sample size\n(15 alerts vs 100-alert bar)", 15.0),
        ("Exploit-aware ranking\n(risk graph score, top 10)", exploit),
        (f"All 4 checks passed\n({model}, {r['operator_ready_count']}/15)", r["operator_ready_count"] / 0.15),
        (f"Clear wording\n({model}, {r['gate_zero_prose_flags']}/15)", r["gate_zero_prose_flags"] / 0.15),
        (f"Exact local facts\n({model}, {r['gate_exact_field_grounding']}/15)", r["gate_exact_field_grounding"] / 0.15),
        ("Judge match with my labels\n(Qwen3.8-27B judge, 18/20)", 90.0),
        ("PLC software links\n(graph fix, 522/527 connected)", 99.1),
        (f"No online commands\n({model}, {r['gate_zero_online_commands']}/15)", r["gate_zero_online_commands"] / 0.15),
    ][::-1]
    fig, ax = plt.subplots(figsize=(10, 5.4))
    for y, (_, value) in enumerate(rows):
        ax.barh(y, 100, color=PALE, height=0.56)
        ax.barh(y, value, color=RED if value < 50 else NAVY, height=0.56)
        ax.text(value + 1.5 if value < 50 else value - 1.5, y, f"{value:.1f}%", va="center", fontweight="bold",
                ha="left" if value < 50 else "right", color=RED if value < 50 else "white")
        ax.text(102, y, "At target" if value >= 99.95 else f"-{100 - value:.1f} pts", va="center", color="#555555")
    ax.axvline(100, color=TEAL, linestyle="--", linewidth=2)
    ax.set_yticks(range(len(rows)), [label for label, _ in rows])
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.set_xlabel("Share of ideal target reached")
    ax.set_title(f"How close is v1.0 to the ideal target?\nModel tested: {model}", color=NAVY, fontweight="bold")
    save(fig, filename)


MODEL_NAMES = {"qwen38_27b": "Qwen 27B (server)", "llama32_3b": "Llama 3B (laptop)", "qwen35_9b": "Qwen 9B",
               "gptoss120b": "gpt-oss 120B (server)", "gemma4": "Gemma 4B (laptop)"}


def headline(ax, title: str, note: str, x: float = 0.0, y: float = 1.0) -> None:
    """Put the finding in bold, with a grey line below it that says what is plotted."""
    ax.annotate(note, (x, y), xycoords="axes fraction", xytext=(0, 10), textcoords="offset points", color="#555555",
                fontsize=11, va="bottom")
    lines = note.count("\n") + 1
    ax.annotate(title, (x, y), xycoords="axes fraction", xytext=(0, 14 + 15 * lines), textcoords="offset points",
                color=NAVY, fontsize=14, fontweight="bold", va="bottom")


def known_exploited() -> None:
    rows = sorted(CHECK["ranking"]["known_exploited"], key=lambda r: r["my_rank"], reverse=True)
    fig, ax = plt.subplots(figsize=(9, 4.6))
    for y, r in enumerate(rows):
        colour = NAVY if r["my_rank"] <= r["severity_rank"] else ORANGE
        if r["my_rank"] != r["severity_rank"]:
            ax.annotate("", (r["my_rank"], y), (r["severity_rank"], y),
                        arrowprops={"arrowstyle": "-", "color": colour, "lw": 2})
        ax.scatter(r["severity_rank"], y, s=75, color="white", edgecolor="#6B7685", linewidth=1.8, zorder=3)
        ax.scatter(r["my_rank"], y, s=85 if r["my_rank"] != r["severity_rank"] else 25, color=colour, zorder=4)
        ax.text(202, y, f"{r['severity_rank']} to {r['my_rank']}", va="center", color=INK, fontweight="bold")
    ax.set_yticks(range(len(rows)), [f"{r['package']} ({'PLC gateway' if 'plc-gateway' in r['machines'] else 'display only'})" for r in rows])
    ax.set_xlim(0, 200)
    ax.set_xlabel(f"Place in the queue of {CHECK['ranking']['total_packages']} packages (1 = fix first)")
    ax.grid(axis="x", color=PALE)
    ax.set_axisbelow(True)
    ax.scatter([], [], s=75, color="white", edgecolor="#6B7685", linewidth=1.8, label="Standard severity sort")
    ax.scatter([], [], s=85, color=NAVY, label="My score: same or earlier")
    ax.scatter([], [], s=85, color=ORANGE, label="My score: later")
    ax.legend(loc="upper center", bbox_to_anchor=(0.4, -0.17), ncol=3, frameon=False, fontsize=11)
    headline(ax, "Known-exploited bugs on the PLC gateway move up; two on the display drop",
             "8 packages on the US government list of actively exploited bugs (CISA KEV). The 3 openssh rows share one bug", x=-0.42)
    save(fig, "known_exploited.png")


def ranking_drivers() -> None:
    fig, (left, right) = plt.subplots(1, 2, figsize=(12, 3.7), gridspec_kw={"wspace": 0.45})
    kept = CHECK["ranking"]["top15_kept_without"]
    names = {"package_links": "Number of\npackage links", "distance": "Distance to\nthe machine", "machine_weights": "Machine\nweights"}
    for y, (key, name) in enumerate(names.items()):
        left.barh(y, 15 - kept[key], color=NAVY if key == "machine_weights" else GREY, height=0.45)
        left.text(15 - kept[key] + 0.3, y, 15 - kept[key], va="center", fontweight="bold")
    left.set_yticks(range(3), names.values())
    left.set_xlim(0, 15.5)
    left.set_xticks([0, 5, 10, 15])
    left.set_xlabel("Top 15 alerts that change")
    headline(left, "Machine weights do most of the work", "Alerts replaced when I remove one part of my score")
    wrong = CHECK["ranking"]["top15_kept_if_weights_wrong"]
    xs = range(len(wrong))
    for x, w in zip(xs, wrong):
        right.plot([x, x], [w["p5"], w["p95"]], color=GREY, lw=7, solid_capstyle="round")
        right.scatter(x, w["median"], s=90, color=NAVY, edgecolor="white", linewidth=1.5, zorder=3)
        right.text(x + 0.14, w["median"], w["median"], va="center", fontweight="bold")
        right.text(x + 0.14, w["p5"], w["p5"], va="center", color="#555555")
    right.set_xticks(xs, [f"\u00b1{w['weight_error_pct']}%" for w in wrong])
    right.set_xlim(-0.4, len(wrong) - 0.4)
    right.set_ylim(0, 16.5)
    right.set_yticks([0, 5, 10, 15])
    right.grid(axis="y", color=PALE)
    right.set_axisbelow(True)
    right.set_xlabel("Random error added to every machine weight")
    right.set_ylabel("Top 15 alerts that stay")
    headline(right, "The list holds if weights are up to 20% wrong",
             f"Dot = middle result, bar = middle 90% of {CHECK['draws']:,} trials")
    save(fig, "ranking_drivers.png")


def pass_grid() -> None:
    fixes = CHECK["model_scores"]["has_fix"]
    order = [i for i, f in enumerate(fixes) if f] + [i for i, f in enumerate(fixes) if not f]
    split = sum(fixes)
    fig, ax = plt.subplots(figsize=(10.5, 3.6))
    for y, (key, name) in enumerate(MODEL_NAMES.items()):
        m = CHECK["model_scores"]["models"][key]
        for x, i in enumerate(order):
            ok, at = m["passed"][i], x + (0.5 if x >= split else 0)
            ax.add_patch(plt.Rectangle((at - 0.46, y - 0.44), 0.92, 0.88, color=NAVY if ok else ORANGE))
            ax.text(at, y, "\u2713" if ok else "\u2717", ha="center", va="center", color="white", fontsize=13,
                    fontfamily="DejaVu Sans")
        for part, at in ((order[:split], 15.6), (order[split:], 17.4)):
            ax.text(at, y, f"{sum(m['passed'][i] for i in part)}/{len(part)}", va="center", ha="center", fontweight="bold")
    ax.set_yticks(range(len(MODEL_NAMES)), MODEL_NAMES.values())
    ax.set_xticks([x + (0.5 if x >= split else 0) for x in range(15)], [f"#{i + 1}" for i in order], fontsize=10)
    ax.text((split - 1) / 2, -0.7, "Alerts that have a fix", ha="center", color=INK)
    ax.text(split + 0.5 + (14 - split) / 2, -0.7, "Alerts with no fix", ha="center", color=INK)
    ax.text(15.6, -0.7, "Fix", ha="center", color=INK)
    ax.text(17.4, -0.7, "No fix", ha="center", color=INK)
    ax.set_xlim(-0.6, 18.2)
    ax.set_ylim(len(MODEL_NAMES) - 0.5, -1.0)
    ax.tick_params(length=0)
    ax.spines[:].set_visible(False)
    ax.set_xlabel("Alert (number = place in my Top 15)", x=0.4)
    headline(ax, "The 3B, 4B and 9B models fail only on alerts with no fix",
             "Blue tick = passed all four checks, orange cross = failed at least one", x=-0.2)
    save(fig, "pass_grid.png")


def pass_rate_certainty() -> None:
    fig, ax = plt.subplots(figsize=(9, 3.4))
    for y, (key, name) in enumerate(MODEL_NAMES.items()):
        m = CHECK["model_scores"]["models"][key]
        low, high = m["ci95_pct"]
        colour = NAVY if key in ("qwen38_27b", "llama32_3b") else GREY
        ax.plot([low, high], [y, y], color=colour, lw=2.5, solid_capstyle="round")
        ax.scatter(m["count"] / 0.15, y, s=90, color=colour, edgecolor="white", linewidth=1.5, zorder=3, clip_on=False)
        ax.text(104, y, f"{m['count']}/15", va="center", fontweight="bold")
        ax.text(116, y, "\u2013" if key == "qwen38_27b" else f"{m['p_vs_27b'] + 1e-9:.3f}", va="center", color=INK)
    ax.text(104, -0.75, "Passed", color="#555555", fontsize=11)
    ax.text(116, -0.75, "p vs 27B", color="#555555", fontsize=11)
    ax.set_yticks(range(len(MODEL_NAMES)), MODEL_NAMES.values())
    ax.set_ylim(len(MODEL_NAMES) - 0.5, -0.6)
    ax.set_xlim(0, 101)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.grid(axis="x", color=PALE)
    ax.set_axisbelow(True)
    ax.set_xlabel("Checklists that pass all four checks")
    headline(ax, "15 alerts are too few to separate the other four models",
             "Dot = score, line = 95% confidence interval, p = exact paired test on the same alerts", x=-0.27, y=1.04)
    save(fig, "pass_rate_certainty.png")


def judge_outcomes() -> None:
    def wins(name: str) -> tuple[int, int, int]:
        lines = (REPO / f"outputs/v3/judge/{name}.jsonl").read_text(encoding="utf-8").splitlines()
        got = [json.loads(x)["resolved_winner"] for x in lines]
        return got.count("model_1"), len(got) - got.count("model_1") - got.count("model_2"), got.count("model_2")

    groups = [("Whole checklist, only my model has the map", "full_{}_vs_gpt_web"),
              ("Whole checklist, both have the map", "full_{}_vs_gpt_graph_web"),
              ("Advice text only, only my model has the map", "advice_{}_vs_gpt_web")]
    fig, ax = plt.subplots(figsize=(10, 4.6))
    y, ticks = 0.0, []
    for title, pattern in groups:
        ax.text(0, y - 0.62, title, color=INK, fontweight="bold")
        for key, name in (("llama32_3b", "Llama 3B"), ("qwen35_9b", "Qwen 9B")):
            values = wins(pattern.format(key))
            left, total = 0.0, sum(values)
            for value, colour, ink in zip(values, (NAVY, MIST, ORANGE), ("white", INK, "white")):
                width = 100 * value / total
                if value:
                    ax.barh(y, width, left=left, color=colour, height=0.6, edgecolor="white", linewidth=2)
                    ax.text(left + width / 2, y, value, ha="center", va="center", color=ink, fontweight="bold")
                left += width
            ticks.append((y, f"{name} (n = {total})"))
            y += 0.75
        y += 0.75
    ax.set_yticks([t for t, _ in ticks], [n for _, n in ticks])
    ax.set_ylim(y - 0.9, -1.0)
    ax.set_xlim(0, 100)
    ax.set_xticks([])
    ax.tick_params(length=0)
    ax.spines[:].set_visible(False)
    for colour, label in ((NAVY, "My offline model wins"), (MIST, "Unclear"), (ORANGE, "GPT-6 Luna with web search wins")):
        ax.barh([0], [0], color=colour, label=label)
    ax.legend(loc="upper center", bbox_to_anchor=(0.42, 0.0), ncol=3, frameon=False, fontsize=11)
    headline(ax, "Local facts beat a larger online model, until it gets the same facts",
             "Number of alerts won. Judge: Qwen 27B, scoring each pair in both orders", x=-0.17)
    save(fig, "judge_outcomes.png")


def alert_ranking() -> None:
    m = json.loads((REPO / "outputs/metrics_summary.json").read_text(encoding="utf-8"))["improved"]
    fig, ax = plt.subplots(figsize=(8.5, 2.6))
    rows = [("My score", "rprop", NAVY), ("Published graph method (VCS)", "vcs", GREY),
            ("Standard severity sort", "cvss_only", GREY)]
    for y, (_, key, colour) in enumerate(rows):
        value = m[f"top_k_low_criticality_{key}"]
        ax.barh(y, value, color=colour, height=0.5)
        ax.text(value + 0.2, y, value, va="center", fontweight="bold")
    ax.set_yticks(range(3), [name for name, _, _ in rows])
    ax.set_xlim(0, 15.5)
    ax.set_xticks([0, 5, 10, 15])
    ax.set_xlabel("Alerts in the Top 15 that only affect lower-priority machines")
    headline(ax, "My Top 15 holds no alerts from lower-priority machines",
             "Partly by design: my score uses the same machine ratings", x=-0.42)
    save(fig, "alert_ranking.png")


def speed() -> None:
    laptop = json.loads((REPO / "outputs/laptop_benchmark.json").read_text(encoding="utf-8"))["backends"]
    # shortcut: the 15.004 s server figure is copied from the README, read it from a file if that run is repeated
    rows = [("Laptop with RTX 4050 graphics\n(3 alerts)", laptop["cuda"]["mean_latency_seconds"], NAVY),
            ("Server processor\n(15 alerts)", 15.004, GREY),
            ("Laptop processor only\n(3 alerts)", laptop["cpu"]["mean_latency_seconds"], GREY)]
    fig, ax = plt.subplots(figsize=(8.5, 3.0))
    for y, (_, value, colour) in enumerate(rows):
        ax.barh(y, value, color=colour, height=0.5)
        ax.text(value + 0.4, y, f"{value:.1f} s", va="center", fontweight="bold")
    ax.set_yticks(range(3), [name for name, _, _ in rows])
    ax.set_xlim(0, 31)
    ax.set_xlabel("Average seconds per checklist")
    headline(ax, "A laptop averages under half a minute per checklist",
             "Llama 3B, fully offline. Laptop speeds come from only 3 alerts", x=-0.42)
    save(fig, "speed.png")


if __name__ == "__main__":
    alert_ranking()
    speed()
    known_exploited()
    ranking_drivers()
    pass_grid()
    pass_rate_certainty()
    judge_outcomes()
    map_vs_nomap()
    model_comparison()
    gap_to_gold("llama32_3b", "Llama-3.2-3B", "gap_to_gold.png")
    gap_to_gold("qwen35_9b", "Qwen3.5-9B", "gap_to_gold_9b.png")
    print("[OK] Charts saved to", OUT)
