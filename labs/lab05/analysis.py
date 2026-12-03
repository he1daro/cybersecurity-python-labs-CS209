import math
import re
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
ALLOWED_MISSING_Y = {"", "—"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]


class AnalysisError(ValueError):
    """Помилка під час аналізу або перевірки коректності обчислень."""


def _is_valid_date(value: str) -> bool:
    if not DATE_PATTERN.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _parse_non_negative_float(value: str) -> float | None:
    cleaned = value.strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        number = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(number) or number < 0:
        return None
    return number


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищує первинну таблицю та повертає (clean_df, rejected_df, quality)."""
    if raw_df.empty:
        empty_clean = pd.DataFrame(columns=RAW_COLUMNS)
        empty_rejected = pd.DataFrame(columns=REJECTED_COLUMNS)
        quality = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return empty_clean, empty_rejected, quality

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.to_dict(orient="records"):
        record_id = str(row.get("record_id", "")).strip()
        observed_at = str(row.get("observed_at", "")).strip()
        group = str(row.get("group", "")).strip()
        x_raw = str(row.get("x", "")).strip()
        y_raw = str(row.get("y", "")).strip()

        reason: str | None = None
        x_val: float | None = None
        y_val: float | None = None

        if not record_id:
            reason = "порожній record_id"
        elif not _is_valid_date(observed_at):
            reason = f"некоректна дата observed_at: {observed_at!r}"
        elif group not in ALLOWED_GROUPS:
            reason = f"невідома група: {group!r}"
        else:
            x_val = _parse_non_negative_float(x_raw)
            if x_val is None:
                reason = f"некоректне значення x: {x_raw!r}"
            elif y_raw in ALLOWED_MISSING_Y:
                y_val = None
            else:
                y_val = _parse_non_negative_float(y_raw)
                if y_val is None:
                    reason = f"некоректне значення y: {y_raw!r}"

        if reason is not None:
            rejected_rows.append(
                {
                    "source_file": row.get("source_file", ""),
                    "card_index": row.get("card_index", ""),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": x_raw,
                    "y": y_raw,
                    "reason": reason,
                }
            )
            continue

        valid_rows.append(
            {
                "source_file": row.get("source_file", ""),
                "card_index": row.get("card_index", ""),
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)

    if valid_rows:
        valid_df = pd.DataFrame(valid_rows, columns=RAW_COLUMNS)
        valid_df["observed_at"] = pd.to_datetime(
            valid_df["observed_at"], format="%Y-%m-%d"
        )
        valid_df["x"] = pd.to_numeric(valid_df["x"], errors="raise")
        valid_df["y"] = pd.to_numeric(valid_df["y"], errors="raise")

        clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").copy()
        duplicate_count = int(len(valid_df) - len(clean_df))
    else:
        clean_df = pd.DataFrame(columns=RAW_COLUMNS)
        duplicate_count = 0

    raw_count = len(raw_df)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise AnalysisError(
            "Порушено баланс кількості записів після очищення: "
            f"{raw_count} != {rejected_count} + {duplicate_count} + {clean_count}"
        )

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Будує зведену таблицю по групах, відсортовану за зростанням group."""
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    if clean_df.empty:
        return pd.DataFrame(columns=columns)

    summary_rows: list[dict[str, Any]] = []
    for group_name, group_df in clean_df.groupby("group", sort=True):
        total_rows = len(group_df)
        known_series = group_df["y"].dropna()
        known_y = len(known_series)
        missing_y = total_rows - known_y

        if known_y == 0:
            mean_y = np.nan
            median_y = np.nan
            above_count = 0
        else:
            mean_y = float(known_series.mean())
            median_y = float(known_series.median())
            above_count = int((known_series >= threshold).sum())

        summary_rows.append(
            {
                "group": group_name,
                "rows": total_rows,
                "known_y": known_y,
                "missing_y": missing_y,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    return pd.DataFrame(summary_rows, columns=columns)


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислює загальні mean_y та std_y (ddof=0) за відомими значеннями y."""
    known_values = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_values.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_values)):
        raise AnalysisError(
            "Масив значень y містить нескінченні або невизначені числа."
        )

    mean_y = float(np.mean(known_values))
    std_y = float(np.std(known_values, ddof=0))

    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise AnalysisError("Не вдалося обчислити скінченні mean_y або std_y.")

    return {"mean_y": mean_y, "std_y": std_y}


def compute_correlation(df: pd.DataFrame) -> dict[str, int | float | str | None]:
    """Обчислює кореляцію Пірсона для повних пар (x, y) з перевіркою обмежень."""
    paired = df[df["x"].notna() & df["y"].notna()]
    pairs = len(paired)

    if pairs < 3:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    x_vals = paired["x"].to_numpy(dtype=float)
    y_vals = paired["y"].to_numpy(dtype=float)

    if np.unique(x_vals).size <= 1 or np.unique(y_vals).size <= 1:
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    result = stats.pearsonr(x_vals, y_vals)
    r_value = float(result.statistic)
    if not math.isfinite(r_value):
        raise AnalysisError("Функція pearsonr повернула нескінченне або NaN значення.")

    return {"pairs": pairs, "r": r_value, "status": "ok"}


def analyze_data(
    raw_df: pd.DataFrame,
    variant: int,
    threshold: float,
) -> dict[str, Any]:
    """Виконує повний аналіз первинної таблиці та повертає таблиці й підсумок."""
    clean_df, rejected_df, quality = clean_records(raw_df)
    if quality["clean_count"] == 0:
        raise AnalysisError("Після очищення не залишилося жодного придатного запису.")

    group_summary_df = build_group_summary(clean_df, threshold=threshold)
    numpy_summary = compute_numpy_summary(clean_df)

    overall_corr = compute_correlation(clean_df)
    by_group_corr = {
        str(group_name): compute_correlation(group_df)
        for group_name, group_df in clean_df.groupby("group", sort=True)
    }

    summary = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }

    return {
        "clean_df": clean_df,
        "rejected_df": rejected_df,
        "group_summary_df": group_summary_df,
        "summary": summary,
    }
