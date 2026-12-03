import pandas as pd
import pytest

from labs.lab05.analysis import analyze_data, clean_records, compute_correlation
from labs.lab05.parsing import parse_page


def test_parse_page_ignores_elements_outside_container() -> None:
    html = """
    <html><body>
      <aside><span class="y">999999</span>Це не запис.</aside>
      <main id="measurements">
        <article class="measurement featured" data-id="V14-001">
          <h2>Спостереження <span>1</span></h2>
          <time datetime="2026-10-19">Дата: 2026-10-19</time>
          <span class="group"> group-1 </span>
          <span class="x"> 12 </span>
          <span class="y"> 15,5 </span>
        </article>
      </main>
    </body></html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0]["source_file"] == "page_1.html"
    assert records[0]["card_index"] == 1
    assert records[0]["record_id"] == "V14-001"
    assert records[0]["y"] == "15,5"


def test_clean_records_handles_comma_missing_and_invalid_y() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V14-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10,5",
                "y": "20,5",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "V14-002",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "15",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "V14-003",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "20",
                "y": "помилка",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)

    assert quality["raw_count"] == 3
    assert quality["clean_count"] == 2
    assert quality["rejected_count"] == 1
    assert quality["missing_y_count"] == 1
    assert clean_df.iloc[0]["x"] == pytest.approx(10.5)
    assert clean_df.iloc[0]["y"] == pytest.approx(20.5)
    assert pd.isna(clean_df.iloc[1]["y"])
    assert rejected_df.iloc[0]["record_id"] == "V14-003"
    assert rejected_df.iloc[0]["reason"] != ""


def test_clean_records_keeps_first_duplicate_id() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V14-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "15",
            },
            {
                "source_file": "page_2.html",
                "card_index": 1,
                "record_id": "V14-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "99",
                "y": "99",
            },
        ]
    )

    clean_df, _, quality = clean_records(raw_df)

    assert quality["clean_count"] == 1
    assert quality["duplicate_count"] == 1
    assert clean_df.iloc[0]["source_file"] == "page_1.html"
    assert clean_df.iloc[0]["x"] == pytest.approx(10.0)


def test_analyze_data_control_example_6_2() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V14-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "V14-002",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "V14-003",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )

    results = analyze_data(raw_df, variant=14, threshold=30)
    group_row = results["group_summary_df"].iloc[0]
    summary = results["summary"]

    assert group_row["rows"] == 3
    assert group_row["known_y"] == 2
    assert group_row["missing_y"] == 1
    assert group_row["mean_y"] == pytest.approx(20.0)
    assert group_row["median_y"] == pytest.approx(20.0)
    assert group_row["above_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_compute_correlation_negative_linear() -> None:
    df = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    result = compute_correlation(df)

    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)
