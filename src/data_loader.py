"""Wczytywanie, walidacja, filtrowanie i eksport zgloszen Helpdesk IT (z pelna anonimizacja PII)."""

from __future__ import annotations

from dataclasses import replace
import io
import json
from pathlib import Path
import re
from typing import Any

import pandas as pd

from src.models import AppInputError, TicketInput, TriageResult, ToolCallRecord
from src.pii import scrub_text_with_known_pii

REQUIRED_TICKET_COLUMNS = {"ticket_id", "title", "description"}

_RESULT_DF_COLUMNS: list[str] = [
    "ticket_id",
    "title",
    "department",
    "variant",
    "ticket_type",
    "category",
    "priority",
    "confidence_score",
    "needs_human_review",
    "duplicate_of",
    "similarity_score",
    "system_name",
    "error_code",
    "device",
    "affected_scope",
    "known_incident_match",
    "sla_target_hours",
    "escalation_team",
    "azure_sentiment",
    "pii_detected",
    "pii_categories",
    "redacted_text",
    "summary",
    "suggested_action",
    "draft_reply",
    "latency_ms",
    "text_records_used",
    "batch_size",
    "estimated_cost_usd",
    "cache_hit",
]

_MASK_TOKEN_RE = re.compile(r"\[(?:PESEL|DOWÓD_OSOBISTY|PASZPORT|NIP|REGON|OSOBA|EMAIL|TELEFON|ADRES|ADRES_IP|DANE_FINANSOWE|IBAN|HASŁO_UKRYTE|ID_NARODOWE|PII:[^\]]+)\]")


def _read_csv_with_fallback(raw_bytes: bytes) -> pd.DataFrame:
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
    df.columns = [str(col).strip() for col in df.columns]
    return df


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

    df = _read_csv_with_fallback(raw_bytes)
    if df.empty:
        raise AppInputError("Plik CSV nie zawiera żadnych wierszy ze zgłoszeniami.")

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
    """Wczytuje zbiór testowy z prawdą odniesienia do ewaluacji (z obsługą utf-8/cp1250)."""
    if not csv_path.exists():
        raise AppInputError(f"Brak zbioru ewaluacyjnego: {csv_path}")
    raw_bytes = csv_path.read_bytes()
    if not raw_bytes or not raw_bytes.strip():
        raise AppInputError("Zbiór testowy jest pusty.")

    df = _read_csv_with_fallback(raw_bytes)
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
    for col in df.columns:
        df[col] = df[col].astype(str).str.strip()
    return df


def _recover_masked_title(raw_title: str, redacted_full_text: str) -> str:
    """Wyodrebnia zamaskowany tytul bez ryzyka blednego podzialu na skrotach z kropka (np. 'ul. Polnej')."""
    title_clean = raw_title.strip()
    if not redacted_full_text:
        return scrub_text_with_known_pii(title_clean)

    # Jesli tytul nie zawieral zadnych zmian na poczatku redacted_full_text, sprawdz dopasowanie prefiksowe
    if redacted_full_text.startswith(f"{title_clean}. "):
        return title_clean

    # Dopasuj na podstawie sufiksu opisu po separatorze '. ': jezeli tytuł mial K kropek '. ',
    # to separator miedzy tytulem a opisem jest (K+1)-szym wystapieniem '. ' poza tokenami maski
    dots_in_title = title_clean.count(". ")
    parts = redacted_full_text.split(". ")
    if len(parts) > dots_in_title + 1:
        candidate = ". ".join(parts[: dots_in_title + 1])
        if _MASK_TOKEN_RE.search(candidate) or candidate == title_clean:
            return candidate

    return scrub_text_with_known_pii(title_clean)


def _apply_pii_mask_to_result(res: TriageResult) -> TriageResult:
    """Zwraca kopię TriageResult z konsekwentnie zamaskowanym PII we wszystkich polach eksportowych."""
    if not res.pii_detected:
        return res

    masked_title = _recover_masked_title(res.title, res.redacted_text)
    # Zbuduj liste wykrytych encji osobowych/adresowych na podstawie surowych encji NER lub roznic, by oczyscic tez frazy
    known_ents = [
        {"text": str(e.get("text", "")), "category": str(e.get("category", ""))}
        for e in res.azure_entities
        if str(e.get("category", "")) in {"Person", "Address", "Email", "PhoneNumber", "IPAddress"}
    ]
    masked_summary = scrub_text_with_known_pii(res.summary, known_ents)
    masked_phrases = [scrub_text_with_known_pii(kp, known_ents) for kp in res.azure_key_phrases]
    masked_entities = [
        {
            **ent,
            "text": scrub_text_with_known_pii(str(ent.get("text", "")), known_ents),
        }
        for ent in res.azure_entities
    ]
    masked_tool_calls: list[ToolCallRecord] = []
    for tc in res.tool_calls:
        new_res = dict(tc.result)
        if "key_phrases" in new_res and isinstance(new_res["key_phrases"], list):
            new_res["key_phrases"] = [scrub_text_with_known_pii(str(x), known_ents) for x in new_res["key_phrases"]]
        masked_tool_calls.append(ToolCallRecord(tool_name=tc.tool_name, arguments=dict(tc.arguments), result=new_res))

    return replace(
        res,
        title=masked_title,
        summary=masked_summary,
        azure_key_phrases=masked_phrases,
        azure_entities=masked_entities,
        tool_calls=masked_tool_calls,
    )


def mask_results_pii(results: list[TriageResult]) -> list[TriageResult]:
    """Zwraca liste wynikow z zamaskowanymi danymi osobowymi w polach tekstowych i metadanych."""
    return [_apply_pii_mask_to_result(res) for res in results]


def results_to_dataframe(results: list[TriageResult], *, mask_pii: bool = False) -> pd.DataFrame:
    """Konwertuje liste wynikow TriageResult do tabeli DataFrame (z zachowaniem schematu kolumn dla pustej listy)."""
    if not results:
        return pd.DataFrame(columns=_RESULT_DF_COLUMNS)

    source = mask_results_pii(results) if mask_pii else results
    rows: list[dict[str, Any]] = []
    for res in source:
        rows.append(
            {
                "ticket_id": res.ticket_id,
                "title": res.title,
                "department": res.department,
                "variant": res.variant,
                "ticket_type": res.ticket_type,
                "category": res.category,
                "priority": res.priority,
                "confidence_score": res.confidence_score,
                "needs_human_review": res.needs_human_review,
                "duplicate_of": res.duplicate_of,
                "similarity_score": res.similarity_score,
                "system_name": res.entities.system_name,
                "error_code": res.entities.error_code,
                "device": res.entities.device,
                "affected_scope": res.entities.affected_scope,
                "known_incident_match": res.known_incident_match,
                "sla_target_hours": res.sla_target_hours,
                "escalation_team": res.escalation_team,
                "azure_sentiment": res.azure_sentiment,
                "pii_detected": res.pii_detected,
                "pii_categories": ", ".join(res.pii_categories),
                "redacted_text": res.redacted_text,
                "summary": res.summary,
                "suggested_action": res.suggested_action,
                "draft_reply": res.draft_reply,
                "latency_ms": res.latency_ms,
                "text_records_used": res.text_records_used,
                "batch_size": res.batch_size,
                "estimated_cost_usd": res.estimated_cost_usd,
                "cache_hit": res.cache_hit,
            }
        )
    return pd.DataFrame(rows, columns=_RESULT_DF_COLUMNS)


def filter_results(
    results: list[TriageResult],
    *,
    categories: list[str] | None = None,
    priorities: list[str] | None = None,
    ticket_types: list[str] | None = None,
    only_known_incidents: bool = False,
    only_pii: bool = False,
    only_needs_review: bool = False,
    only_duplicates: bool = False,
    search_query: str = "",
) -> list[TriageResult]:
    """Filtruje wyniki triage wedlug kategorii, priorytetu, typu ITIL, incydentow, PII, pewnosci, duplikatow i frazy."""
    needle = search_query.strip().lower()
    filtered: list[TriageResult] = []
    for res in results:
        if categories and res.category not in categories:
            continue
        if priorities and res.priority not in priorities:
            continue
        if ticket_types and res.ticket_type not in ticket_types:
            continue
        if only_known_incidents and not res.known_incident_match:
            continue
        if only_pii and not res.pii_detected:
            continue
        if only_needs_review and not res.needs_human_review:
            continue
        if only_duplicates and not res.duplicate_of:
            continue
        if needle:
            haystack = " ".join(
                [
                    res.ticket_id,
                    res.title,
                    res.department,
                    res.ticket_type,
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


def export_results_csv_bytes(
    results: list[TriageResult],
    *,
    mask_pii: bool = False,
    dataframe: pd.DataFrame | None = None,
) -> bytes:
    df = dataframe if dataframe is not None else results_to_dataframe(results, mask_pii=mask_pii)
    return df.to_csv(index=False).encode("utf-8-sig")


def export_results_json_bytes(results: list[TriageResult], *, mask_pii: bool = False) -> bytes:
    items = mask_results_pii(results) if mask_pii else results
    payload = [res.to_dict() for res in items]
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
