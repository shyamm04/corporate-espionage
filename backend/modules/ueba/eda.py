"""
Exploratory Data Analysis for UEBA synthetic activity data.

Saves plots to backend/modules/ueba/artifacts/.
Prints a short insight summary to stdout.

Run standalone:
    python -m modules.ueba.eda
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

ARTIFACTS_DIR = Path(__file__).parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

# Optional: only import plotly/matplotlib if available
try:
    import plotly.express as px
    import plotly.graph_objects as go
    from plotly.subplots import make_subplots
    _PLOTLY = True
except ImportError:  # pragma: no cover
    _PLOTLY = False
    logger.warning("Plotly not installed — EDA plots will be skipped")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _save(fig, name: str) -> None:
    if not _PLOTLY:
        return
    path = ARTIFACTS_DIR / f"{name}.html"
    fig.write_html(str(path))
    logger.info("Saved EDA plot: %s", path)


def _activity_to_df(records) -> pd.DataFrame:
    """Convert a list of ActivityRecord (or dicts) to a DataFrame."""
    if not records:
        return pd.DataFrame()
    if hasattr(records[0], "model_dump"):
        data = [r.model_dump() for r in records]
    else:
        data = records
    df = pd.DataFrame(data)
    df["date"] = pd.to_datetime(df["date"])
    return df


# ---------------------------------------------------------------------------
# Individual plots
# ---------------------------------------------------------------------------


def plot_distributions(df: pd.DataFrame) -> None:
    """Histograms of key metrics across all employees and days."""
    if not _PLOTLY or df.empty:
        return
    metrics = ["files_accessed", "confidential_files_accessed", "downloads",
               "failed_logins", "login_hour"]
    fig = make_subplots(rows=2, cols=3, subplot_titles=metrics)
    for i, m in enumerate(metrics):
        row, col = divmod(i, 3)
        fig.add_trace(
            go.Histogram(x=df[m].dropna(), name=m, nbinsx=40, showlegend=False),
            row=row + 1, col=col + 1,
        )
    fig.update_layout(title_text="Metric Distributions (all employees, all days)",
                      height=500)
    _save(fig, "distributions")


def plot_login_hour_histogram(df: pd.DataFrame) -> None:
    if not _PLOTLY or df.empty:
        return
    fig = px.histogram(df, x="login_hour", nbins=48,
                       title="Login Hour Distribution",
                       labels={"login_hour": "Hour of day (0–24)"})
    fig.add_vline(x=7, line_dash="dash", line_color="orange",
                  annotation_text="Business start")
    fig.add_vline(x=19, line_dash="dash", line_color="orange",
                  annotation_text="Business end")
    _save(fig, "login_hour_histogram")


def plot_correlation_heatmap(df: pd.DataFrame) -> None:
    if not _PLOTLY or df.empty:
        return
    num_cols = ["files_accessed", "confidential_files_accessed",
                "downloads", "failed_logins", "login_hour", "device_count"]
    corr = df[num_cols].corr()
    fig = px.imshow(corr, text_auto=".2f", color_continuous_scale="RdBu_r",
                    title="Feature Correlation Heatmap", aspect="auto")
    _save(fig, "correlation_heatmap")


def plot_per_employee_boxplots(df: pd.DataFrame, metric: str = "files_accessed",
                                top_n: int = 20) -> None:
    if not _PLOTLY or df.empty:
        return
    # Show only a sample of employees for readability
    sample_ids = sorted(df["employee_id"].unique())[:top_n]
    subset = df[df["employee_id"].isin(sample_ids)]
    fig = px.box(subset, x="employee_id", y=metric,
                 title=f"Per-employee distribution: {metric} (first {top_n} employees)")
    fig.update_layout(xaxis_tickangle=45)
    _save(fig, f"boxplot_{metric}")


def plot_outlier_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Return a DataFrame of extreme outliers (z > 4 from global mean)."""
    metrics = ["files_accessed", "downloads", "failed_logins"]
    outlier_rows = []
    for m in metrics:
        col = df[m]
        mean, std = col.mean(), col.std()
        if std < 1e-9:
            continue
        z = (col - mean) / std
        extreme = df[np.abs(z) > 4].copy()
        if extreme.empty:
            continue
        extreme["metric"] = m
        extreme["z_score"] = z[extreme.index]
        outlier_rows.append(extreme)
    if not outlier_rows:
        return pd.DataFrame()
    out_df = pd.concat(outlier_rows).sort_values("z_score", ascending=False)

    if _PLOTLY:
        fig = px.scatter(
            out_df, x="date", y=out_df.columns.intersection(["files_accessed", "downloads"]).tolist()[0]
            if "files_accessed" in out_df.columns else "downloads",
            color="employee_id",
            hover_data=["metric", "z_score"],
            title="Extreme Outlier Events (|z| > 4)",
        )
        _save(fig, "outlier_events")

    return out_df


def missing_value_report(df: pd.DataFrame) -> None:
    """Print missing/invalid value counts."""
    total = len(df)
    print("\n── Missing/Invalid Value Report ──────────────────────────────")
    for col in df.columns:
        n_null = df[col].isna().sum()
        pct = 100 * n_null / max(total, 1)
        if n_null:
            print(f"  {col:<40} {n_null:>6} missing  ({pct:.1f}%)")
        # Check for negative values in numeric columns
        if pd.api.types.is_numeric_dtype(df[col]):
            n_neg = (df[col] < 0).sum()
            if n_neg:
                print(f"  {col:<40} {n_neg:>6} negative values")
    print("  (No other issues found)" if df.isna().sum().sum() == 0 else "")
    print("──────────────────────────────────────────────────────────────\n")


def print_insight_summary(df: pd.DataFrame) -> None:
    """Print key statistical insights to stdout."""
    print("\n╔══════════════════════════════════════════════════════════════╗")
    print("║          UEBA EDA — Insight Summary                         ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    n_emp = df["employee_id"].nunique()
    n_days = df["date"].nunique()
    print(f"  Employees:            {n_emp}")
    print(f"  Days of history:      {n_days}")
    print(f"  Total activity rows:  {len(df)}")
    print()
    for m in ["files_accessed", "downloads", "login_hour", "failed_logins"]:
        if m not in df.columns:
            continue
        s = df[m].dropna()
        print(f"  {m:<36}  mean={s.mean():.1f}  std={s.std():.1f}  "
              f"p50={s.median():.1f}  max={s.max():.0f}")
    off = df["off_hours_flag"].sum() if "off_hours_flag" in df.columns else 0
    print(f"\n  Off-hours events:     {off} ({100*off/len(df):.1f}%)")

    # Hero employee
    hero = df[df["employee_id"] == "EMP104"]
    if not hero.empty:
        last = hero.sort_values("date").iloc[-1]
        print(f"\n  EMP104 final day:")
        print(f"    files_accessed={last['files_accessed']}  "
              f"downloads={last['downloads']}  "
              f"login_hour={last['login_hour']:.2f}")
    print("╚══════════════════════════════════════════════════════════════╝\n")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run_eda(records=None) -> None:
    """
    Run the full EDA pipeline.

    Parameters
    ----------
    records:
        List of ActivityRecord or dicts.  If None, generates fresh data.
    """
    if records is None:
        from modules.ueba.data_generator import generate_all_activity
        records = generate_all_activity()

    df = _activity_to_df(records)
    if df.empty:
        logger.warning("No data to analyse")
        return

    print_insight_summary(df)
    missing_value_report(df)
    plot_distributions(df)
    plot_login_hour_histogram(df)
    plot_correlation_heatmap(df)
    plot_per_employee_boxplots(df, metric="files_accessed")
    plot_per_employee_boxplots(df, metric="downloads")
    outliers = plot_outlier_summary(df)
    if not outliers.empty:
        print(f"  Extreme outlier events found: {len(outliers)}")
    logger.info("EDA complete — plots saved to %s", ARTIFACTS_DIR)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_eda()
