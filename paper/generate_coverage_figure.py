from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter


K = [1, 2, 3, 4, 5, 6, 7, 8]
COVERAGE = [
    0.8901639344262295,
    0.909016393442623,
    0.926967213114754,
    0.9377322404371585,
    0.9444808743169399,
    0.949535519125683,
    0.9536065573770491,
    0.9566393442622951,
]


def main() -> None:
    output = Path(__file__).with_name("coverage_by_k.png")
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
    })
    fig, ax = plt.subplots(figsize=(6.8, 3.6), dpi=180)
    ax.plot(K, COVERAGE, color="#2463A6", marker="o", linewidth=2.2, markersize=5)
    ax.axhline(0.90, color="#A63D40", linestyle="--", linewidth=1.4, label="Frozen 90% gate")
    ax.fill_between(K, [0.90] * len(K), COVERAGE, where=[value >= 0.90 for value in COVERAGE], color="#2463A6", alpha=0.10)
    ax.set_xlabel("Maximum revealed probabilities ($k$)")
    ax.set_ylabel("Safe coverage")
    ax.set_xticks(K)
    ax.set_ylim(0.88, 0.965)
    ax.yaxis.set_major_formatter(PercentFormatter(1.0, decimals=0))
    ax.grid(axis="y", color="#D6DBE3", linewidth=0.7)
    ax.legend(frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(output, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    main()
