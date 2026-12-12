"""Filtrowanie szumu i aktywna anonimizacja (redakcja) polskich danych wrazliwych PII."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Kategorie Azure PII generujace w zgloszeniach IT nadmiarowe falszywe alarmy (np. nazwy stanowisk, firm, daty)
_IGNORED_AZURE_PII_CATEGORIES: frozenset[str] = frozenset(
    {
        "PersonType",
        "Organization",
        "DateTime",
        "Quantity",
        "Age",
        "URL",
    }
)

# Techniczne identyfikatory kont/stacji/serwerow, ktore nie sa danymi osobowymi RODO
_TECHNICAL_ID_RE = re.compile(
    r"^(?:USR|PRD|ADM|KSG|MKT|ZAR|LOG|HR|IT|FIN|DC|SQL|VPN|MI|INC|EVAL|ROW|LIVE)-[A-Za-z0-9_-]+$",
    flags=re.IGNORECASE,
)

# Nazwy polskich aplikacji branzowych bywajace mylone przez ogolny model NER/PII z nazwiskami (np. Szafir)
_KNOWN_SOFTWARE_TOKENS: frozenset[str] = frozenset(
    {"szafir", "płatnik", "optima", "comarch", "jira", "zendesk"}
)

_CATEGORY_MASKS: dict[str, str] = {
    "PLNationalID": "[PESEL]",
    "PLIdentityCard": "[DOWÓD_OSOBISTY]",
    "PLPassportNumber": "[PASZPORT]",
    "PLTaxIdentification": "[NIP]",
    "PLTaxIdentificationNumber": "[NIP]",
    "PLREGONNumber": "[REGON]",
    "Person": "[OSOBA]",
    "Email": "[EMAIL]",
    "PhoneNumber": "[TELEFON]",
    "Address": "[ADRES]",
    "IPAddress": "[ADRES_IP]",
    "CreditCardNumber": "[DANE_FINANSOWE]",
    "InternationalBankingAccountNumber": "[IBAN]",
    "IBAN": "[IBAN]",
    "SWIFTCode": "[DANE_FINANSOWE]",
    "Secret": "[HASŁO_UKRYTE]",
}

# Lookaround wyklucza fragmenty dluzszych kluczy z myslnikami/kropkami/prefiksami hex (np. BitLocker, GUID, 0x...)
_PESEL_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d{11}(?![A-Za-z0-9_.-])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PL_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:\+48[\s-]?)?(?:\d{3}[\s-]\d{3}[\s-]\d{3}|\d{2}[\s-]\d{3}[\s-]\d{2}[\s-]\d{2})(?![A-Za-z0-9_.-])"
)
_PL_DOWOD_RE = re.compile(
    r"\b(?:dow[oó]d(?:\s+osobisty)?|seria)\s*[:=]?\s*([A-Z]{3}\s?\d{6})\b",
    flags=re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"\b(?:hasło|haslo|password|pin|klucz\s+prywatny)\s*(?:to|[:=])\s*([^\s,;]+)",
    flags=re.IGNORECASE,
)

# Tablica lokalnych regul ochronnych: (regex, indeks_grupy, kategoria_pii)
_LOCAL_PII_RULES: tuple[tuple[re.Pattern[str], int, str], ...] = (
    (_PESEL_RE, 0, "PLNationalID"),
    (_EMAIL_RE, 0, "Email"),
    (_PL_PHONE_RE, 0, "PhoneNumber"),
    (_PL_DOWOD_RE, 1, "PLIdentityCard"),
    (_SECRET_RE, 1, "Secret"),
)


@dataclass(frozen=True)
class PiiRedactionResult:
    """Wynik filtrowania i maskowania danych wrazliwych w tresci zgloszenia."""

    detected: bool
    categories: list[str]
    redacted_text: str
    accepted_entities: list[dict[str, Any]]


def mask_for_pii_category(category: str) -> str:
    if category in _CATEGORY_MASKS:
        return _CATEGORY_MASKS[category]
    if "Passport" in category:
        return "[PASZPORT]"
    if "TaxIdentification" in category:
        return "[NIP]"
    if "NationalID" in category or "NationalIdentification" in category:
        return "[ID_NARODOWE]"
    if "Card" in category or "Bank" in category:
        return "[DANE_FINANSOWE]"
    return f"[PII:{category}]"


def filter_and_redact_pii(
    text: str,
    raw_azure_pii_entities: list[dict[str, Any]] | None = None,
    *,
    min_confidence: float = 0.75,
) -> PiiRedactionResult:
    """Filtruje encje PII z Azure AI Language, uzupelnia polskimi wzorcami i zwraca zamaskowany tekst."""
    if not text:
        return PiiRedactionResult(detected=False, categories=[], redacted_text="", accepted_entities=[])

    spans: list[tuple[int, int, str]] = []
    accepted: list[dict[str, Any]] = []

    for ent in raw_azure_pii_entities or []:
        cat = str(ent.get("category", "")).strip()
        if not cat or cat in _IGNORED_AZURE_PII_CATEGORIES:
            continue

        ent_text = str(ent.get("text", "")).strip()
        if ent_text and (_TECHNICAL_ID_RE.match(ent_text) or ent_text.lower() in _KNOWN_SOFTWARE_TOKENS):
            continue

        conf = float(ent.get("confidenceScore", 1.0))
        threshold = max(min_confidence, 0.80) if cat == "Address" else min_confidence
        if conf < threshold:
            continue

        offset = ent.get("offset")
        length = ent.get("length")
        if (
            isinstance(offset, int)
            and isinstance(length, int)
            and 0 <= offset
            and length > 0
            and offset + length <= len(text)
        ):
            start, end = offset, offset + length
        elif ent_text:
            found = text.find(ent_text)
            if found == -1:
                continue
            start, end = found, found + len(ent_text)
        else:
            continue

        spans.append((start, end, cat))
        accepted.append(
            {
                "text": text[start:end],
                "category": cat,
                "confidenceScore": round(conf, 3),
                "offset": start,
                "length": end - start,
            }
        )

    # Lokalne wzorce ochronne dla krytycznych polskich identyfikatorow i wyciekow hasel
    for pattern, group_idx, category in _LOCAL_PII_RULES:
        for m in pattern.finditer(text):
            spans.append((m.start(group_idx), m.end(group_idx), category))

    if not spans:
        return PiiRedactionResult(detected=False, categories=[], redacted_text=text, accepted_entities=[])

    # Scal nakladajace sie zakresy (preferuj wczesniejszy poczatek i dluzszy span)
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, cat in spans:
        if not merged:
            merged.append((start, end, cat))
            continue
        prev_start, prev_end, prev_cat = merged[-1]
        if start < prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_cat)
        else:
            merged.append((start, end, cat))

    categories_ordered: list[str] = []
    parts: list[str] = []
    cursor = 0
    for start, end, cat in merged:
        if cat not in categories_ordered:
            categories_ordered.append(cat)
        parts.append(text[cursor:start])
        parts.append(mask_for_pii_category(cat))
        cursor = end
    parts.append(text[cursor:])

    return PiiRedactionResult(
        detected=True,
        categories=categories_ordered,
        redacted_text="".join(parts),
        accepted_entities=accepted,
    )


def scrub_text_with_known_pii(
    target_text: str,
    accepted_entities: list[dict[str, Any]] | None = None,
) -> str:
    """Maskuje w podanym fragmencie (np. tytule, frazie kluczowej, podsumowaniu) zarówno wzorce PII, jak i encje wykryte przez Azure."""
    if not target_text:
        return ""
    synthetic_entities: list[dict[str, Any]] = []
    for ent in accepted_entities or []:
        ent_txt = str(ent.get("text", "")).strip()
        ent_cat = str(ent.get("category", "")).strip()
        if not ent_txt or not ent_cat:
            continue
        start_idx = 0
        while True:
            pos = target_text.find(ent_txt, start_idx)
            if pos == -1:
                break
            synthetic_entities.append(
                {
                    "text": ent_txt,
                    "category": ent_cat,
                    "confidenceScore": 1.0,
                    "offset": pos,
                    "length": len(ent_txt),
                }
            )
            start_idx = pos + len(ent_txt)
    return filter_and_redact_pii(target_text, synthetic_entities).redacted_text
