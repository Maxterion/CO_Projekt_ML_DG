"""Wczytywanie, walidacja, filtrowanie i eksport zgloszen Helpdesk IT."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pandas as pd

from src.models import AppInputError, TicketInput, TriageResult

REQUIRED_TICKET_COLUMNS = {"ticket_id", "title", "description"}


def load_tickets_csv(source: Path | io.BytesIO | bytes) -> list[TicketInput]:
    """Wczytuje zgloszenia z pliku CSV z walidacja pustych danych i brakujacych kolumn."""
    if isinstance(source, Path):
        if not source.exists():
            raise AppInputError(f"Nie znaleziono pliku: {source}")
        raw_bytes = source.read_bytes()
    elif isinstance(source, bytes):
        raw_bytes = source
    else:
        raw_bytes = source.read()

    if not raw_bytes or not raw_bytes.strip():
        raise AppInputError("Przekazany plik CSV jest pusty.")

    df = None
    last_err: Exception | None = None
    for encoding in ("utf-8-sig", "utf-8", "cp1250"):
        try:
            df = pd.read_csv(io.BytesIO(raw_bytes), encoding=encoding, dtype=str).fillna("")
            break
        except (UnicodeDecodeError, pd.errors.EmptyDataError, pd.errors.ParserError) as exc:
            last_err = exc

    if df is None:
        raise AppInputError(
            f"Nie udało się odczytać pliku CSV (błędny format lub kodowanie): {last_err}"
        )

    if df.empty:
        raise AppInputError("Plik CSV nie zawiera żadnych wierszy ze zgłoszeniami.")

    df.columns = [str(col).strip() for col in df.columns]
    missing = REQUIRED_TICKET_COLUMNS - set(df.columns)
    if missing:
        raise AppInputError(
            f"Brak wymaganych kolumn w pliku CSV: {', '.join(sorted(missing))}. "
            "Wymagane kolumny: ticket_id, title, description (opcjonalnie: department)."
        )

    tickets: list[TicketInput] = []
    for idx, row in df.iterrows():
        ticket = TicketInput(
            ticket_id=str(row.get("ticket_id", "")).strip() or f"ROW-{idx + 1}",
            title=str(row.get("title", "")).strip(),
            description=str(row.get("description", "")).strip(),
            department=str(row.get("department", "Nieokreślony")).strip() or "Nieokreślony",
        )
        try:
            ticket.validate()
        except AppInputError as exc:
            raise AppInputError(f"Błąd w wierszu {idx + 1} ({ticket.ticket_id}): {exc}") from exc
        tickets.append(ticket)

    return tickets


def load_eval_dataframe(csv_path: Path) -> pd.DataFrame:
    """Wczytuje zbiór testowy z prawdą odniesienia do ewaluacji."""
    if not csv_path.exists():
        raise AppInputError(f"Brak zbioru ewaluacyjnego: {csv_path}")
    df = pd.read_csv(csv_path, encoding="utf-8-sig", dtype=str).fillna("")
    required = {
        "ticket_id",
        "title",
        "description",
        "expected_category",
        "expected_priority",
    }
    missing = required - set(df.columns)
    if missing:
        raise AppInputError(
            f"Brak wymaganych kolumn w zbiorze testowym: {', '.join(sorted(missing))}"
        )
    if df.empty:
        raise AppInputError("Zbiór testowy jest pusty.")
    return df


def results_to_dataframe(results: list[TriageResult]) -> pd.DataFrame:
    """Konwertuje liste wynikow TriageResult do tabeli DataFrame."""
    rows: list[dict[str, Any]] = []
    for res in results:
        rows.append(
            {
                "ticket_id": res.ticket_id,
                "title": res.title,
                "department": res.department,
                "variant": res.variant,
                "category": res.category,
                "priority": res.priority,
                "system_name": res.entities.system_name,
                "error_code": res.entities.error_code,
                "device": res.entities.device,
                "affected_scope": res.entities.affected_scope,
                "known_incident_match": res.known_incident_match,
                "sla_target_hours": res.sla_target_hours,
                "escalation_team": res.escalation_team,
                "azure_sentiment": res.azure_sentiment,
                "pii_detected": res.pii_detected,
                "summary": res.summary,
                "suggested_action": res.suggested_action,
                "draft_reply": res.draft_reply,
                "latency_ms": res.latency_ms,
                "text_records_used": res.text_records_used,
                "estimated_cost_usd": res.estimated_cost_usd,
                "cache_hit": res.cache_hit,
            }
        )
    return pd.DataFrame(rows)


def filter_results(
    results: list[TriageResult],
    *,
    categories: list[str] | None = None,
    priorities: list[str] | None = None,
    only_known_incidents: bool = False,
    search_query: str = "",
) -> list[TriageResult]:
    """Filtruje wyniki triage wedlug kategorii, priorytetu, incydentow i frazy."""
    needle = search_query.strip().lower()
    filtered: list[TriageResult] = []
    for res in results:
        if categories and res.category not in categories:
            continue
        if priorities and res.priority not in priorities:
            continue
        if only_known_incidents and not res.known_incident_match:
            continue
        if needle:
            haystack = " ".join(
                [
                    res.ticket_id,
                    res.title,
                    res.department,
                    res.summary,
                    res.entities.system_name,
                    res.entities.error_code,
                    res.entities.device,
                ]
            ).lower()
            if needle not in haystack:
                continue
        filtered.append(res)
    return filtered


def export_results_csv_bytes(results: list[TriageResult]) -> bytes:
    df = results_to_dataframe(results)
    return df.to_csv(index=False, encoding="utf-8-sig").encode("utf-8-sig")


def export_results_json_bytes(results: list[TriageResult]) -> bytes:
    payload = [res.to_dict() for res in results]
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
