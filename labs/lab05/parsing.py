from bs4 import BeautifulSoup, Tag


class PageStructureError(ValueError):
    """Помилка структури HTML-сторінки (відсутній контейнер або картки)."""


def _extract_text(card: Tag, selector: str) -> str:
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _extract_attr(element: Tag | None, attr: str) -> str:
    if element is None:
        return ""
    value = element.get(attr)
    if isinstance(value, str):
        return value.strip()
    return ""


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    """Розбирає HTML-сторінку та повертає список первинних записів."""
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one("main#measurements")
    if container is None:
        raise PageStructureError(
            f"У файлі {source_file} відсутній контейнер main#measurements."
        )

    cards = container.select("article.measurement")
    if not cards:
        raise PageStructureError(
            f"У файлі {source_file} не знайдено жодної картки article.measurement."
        )

    records: list[dict[str, str | int]] = []
    for index, card in enumerate(cards, start=1):
        time_el = card.select_one("time")
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _extract_attr(card, "data-id"),
                "observed_at": _extract_attr(time_el, "datetime"),
                "group": _extract_text(card, ".group"),
                "x": _extract_text(card, ".x"),
                "y": _extract_text(card, ".y"),
            }
        )

    return records
