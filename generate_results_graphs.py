from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "results_graphs"


RESULTS = {
    "Upload": 4425.193,
    "Audit": 3793.264,
    "Insert": 168.497,
    "Modify": 188.583,
    "Delete": 128.004,
}

FAILED_DYNAMIC_ATTEMPTS = 9
SUCCESSFUL_DYNAMIC_ATTEMPTS = 13
AUDIT_OUTCOMES = {"PASS": 1, "FAIL": 0}


def ensure_output_dir() -> None:
    OUTPUT_DIR.mkdir(exist_ok=True)


def save_plot(filename: str) -> Path:
    path = OUTPUT_DIR / filename
    plt.tight_layout()
    plt.savefig(path, dpi=240, bbox_inches="tight", facecolor="white")
    plt.close()
    return path


def build_computational_cost_chart() -> Path:
    labels = list(RESULTS.keys())
    values = list(RESULTS.values())
    colors = ["#0f766e", "#1d4ed8", "#d97706", "#9333ea", "#dc2626"]

    plt.figure(figsize=(10, 5.8))
    bars = plt.bar(labels, values, color=colors, width=0.62)
    plt.title("Computational Cost of the Implemented BC-CIAS-SIP Prototype", fontsize=13, weight="bold")
    plt.xlabel("Operation", fontsize=11)
    plt.ylabel("Average Time (ms)", fontsize=11)
    plt.grid(axis="y", linestyle="--", alpha=0.28)
    plt.xticks(fontsize=10)
    plt.yticks(fontsize=10)

    for bar, value in zip(bars, values):
        offset = 65 if value > 500 else 8
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            value + offset,
            f"{value:.3f}",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    return save_plot("fig1_computational_cost.png")


def build_dynamic_outcome_chart() -> Path:
    labels = ["Successful", "Failed"]
    values = [SUCCESSFUL_DYNAMIC_ATTEMPTS, FAILED_DYNAMIC_ATTEMPTS]
    colors = ["#16a34a", "#dc2626"]

    plt.figure(figsize=(7.6, 5.2))
    bars = plt.bar(labels, values, color=colors, width=0.58)
    plt.title("Dynamic Operation Outcome Summary", fontsize=13, weight="bold")
    plt.ylabel("Count", fontsize=11)
    plt.grid(axis="y", linestyle="--", alpha=0.28)

    for bar, value in zip(bars, values):
        plt.text(bar.get_x() + bar.get_width() / 2, value + 0.2, str(value), ha="center", va="bottom", fontsize=10)

    return save_plot("fig2_dynamic_outcomes.png")


def build_dynamic_operation_cost_chart() -> Path:
    labels = ["Insert", "Modify", "Delete"]
    values = [RESULTS["Insert"], RESULTS["Modify"], RESULTS["Delete"]]
    colors = ["#d97706", "#9333ea", "#dc2626"]

    plt.figure(figsize=(8.4, 5.4))
    bars = plt.bar(labels, values, color=colors, width=0.58)
    plt.title("Execution Time of Dynamic Operations", fontsize=13, weight="bold")
    plt.xlabel("Dynamic Operation", fontsize=11)
    plt.ylabel("Average Time (ms)", fontsize=11)
    plt.grid(axis="y", linestyle="--", alpha=0.28)

    for bar, value in zip(bars, values):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            value + 4,
            f"{value:.3f}",
            ha="center",
            va="bottom",
            fontsize=10,
        )

    return save_plot("fig4_dynamic_operation_cost.png")


def build_upload_audit_cost_chart() -> Path:
    labels = ["Upload", "Audit"]
    values = [RESULTS["Upload"], RESULTS["Audit"]]
    colors = ["#0f766e", "#1d4ed8"]

    plt.figure(figsize=(7.8, 5.4))
    bars = plt.bar(labels, values, color=colors, width=0.56)
    plt.title("Execution Time of Upload and Audit Operations", fontsize=13, weight="bold")
    plt.xlabel("Operation", fontsize=11)
    plt.ylabel("Average Time (ms)", fontsize=11)
    plt.grid(axis="y", linestyle="--", alpha=0.28)

    for bar, value in zip(bars, values):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            value + 45,
            f"{value:.3f}",
            ha="center",
            va="bottom",
            fontsize=10,
        )

    return save_plot("fig5_upload_audit_cost.png")


def build_audit_distribution_chart() -> Path:
    labels = list(AUDIT_OUTCOMES.keys())
    values = list(AUDIT_OUTCOMES.values())
    colors = ["#16a34a", "#dc2626"]

    plt.figure(figsize=(6, 6))
    plt.pie(
        values,
        labels=labels,
        autopct=lambda pct: f"{pct:.1f}%" if pct > 0 else "",
        colors=colors,
        startangle=90,
        textprops={"fontsize": 10},
    )
    plt.title("Audit Result Distribution", fontsize=13, weight="bold")
    return save_plot("fig3_audit_distribution.png")


def write_summary() -> Path:
    path = OUTPUT_DIR / "results_summary.json"
    path.write_text(
        json.dumps(
            {
                "averages_ms": RESULTS,
                "successful_dynamic_attempts": SUCCESSFUL_DYNAMIC_ATTEMPTS,
                "failed_dynamic_attempts": FAILED_DYNAMIC_ATTEMPTS,
                "audit_outcomes": AUDIT_OUTCOMES,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def main() -> None:
    ensure_output_dir()
    generated = [
        build_computational_cost_chart(),
        build_dynamic_outcome_chart(),
        build_audit_distribution_chart(),
        build_dynamic_operation_cost_chart(),
        build_upload_audit_cost_chart(),
        write_summary(),
    ]
    print("Generated files:")
    for path in generated:
        print(path)


if __name__ == "__main__":
    main()
