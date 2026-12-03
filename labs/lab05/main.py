import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import AnalysisError, analyze_data
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

VARIANT_THRESHOLD = 30
INPUT_FILES = ("page_1.html", "page_2.html")


class PipelineInputError(ValueError):
    """Помилка вхідних параметрів, шляхів або кодування файлів."""


def _validate_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            raise PipelineInputError(
                f"Шлях для результатів не є каталогом: {output_dir}"
            )
        if any(output_dir.iterdir()):
            raise PipelineInputError(
                f"Цільовий каталог результатів непорожній: {output_dir}. "
                "Вкажіть новий або порожній каталог, щоб не перезаписати дані."
            )


def _read_html_file(file_path: Path) -> str:
    if not file_path.exists() or not file_path.is_file():
        raise PipelineInputError(f"Не знайдено вхідний файл: {file_path}")
    try:
        return file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise PipelineInputError(
            f"Файл {file_path} не є коректним текстом у кодуванні UTF-8."
        ) from exc
    except OSError as exc:
        raise PipelineInputError(
            f"Не вдалося прочитати файл {file_path}: {exc}"
        ) from exc


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    """Виконує повний цикл: перевірка, читання, парсинг, аналіз і запис звітів."""
    if not input_dir.exists() or not input_dir.is_dir():
        raise PipelineInputError(
            f"Вхідний каталог не знайдено або це не каталог: {input_dir}"
        )

    _validate_output_dir(output_dir)

    all_records: list[dict[str, str | int]] = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        html = _read_html_file(file_path)
        all_records.extend(parse_page(html, source_file=filename))

    raw_df = pd.DataFrame(all_records)
    results = analyze_data(
        raw_df=raw_df,
        variant=VARIANT_NUMBER,
        threshold=VARIANT_THRESHOLD,
    )

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        results["clean_df"].to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8",
            date_format="%Y-%m-%d",
        )
        results["rejected_df"].to_csv(
            output_dir / "rejected.csv",
            index=False,
            encoding="utf-8",
        )
        results["group_summary_df"].to_csv(
            output_dir / "group_summary.csv",
            index=False,
            encoding="utf-8",
        )
        with (output_dir / "summary.json").open("w", encoding="utf-8") as fh:
            json.dump(
                results["summary"],
                fh,
                ensure_ascii=False,
                indent=2,
                allow_nan=False,
            )
    except OSError as exc:
        raise OSError(
            f"Помилка запису у каталог {output_dir}: {exc}. "
            "Результат може бути неповним."
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аналітичний звіт за двома HTML-сторінками (варіант 14)."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Каталог із файлами page_1.html та page_2.html.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Новий або порожній каталог для збереження результатів.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        run_pipeline(input_dir=args.input_dir, output_dir=args.output_dir)
    except (PipelineInputError, PageStructureError, AnalysisError, OSError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(f"Готово. Усі 4 вихідні файли збережено до {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
