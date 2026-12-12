"""Moduly wiedzy domenowej ITSM: polityka SLA (ITIL 2D), baza incydentow masowych oraz detekcja nowych klastrow awarii."""

from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any

from src.config import DATA_DIR
from src.models import PRIORITIES, TriageResult

# Generyczne nazwy pakietow/dostawcow, ktore same w sobie nie powinny wyzwalac awarii konkretnego podsystemu
_BROAD_SUITE_NAMES = {"microsoft", "microsoft 365", "office 365", "m365"}

_PRIORITY_RANK = {p: idx for idx, p in enumerate(PRIORITIES)}  # 0=Krytyczny ... 3=Niski


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def lookup_sla_policy(
    category: str,
    affected_scope: str = "pojedynczy_uzytkownik",
    data_dir: Path | None = None,
    *,
    ticket_type: str = "Incydent",
) -> dict[str, Any]:
    """Odczytuje polityke SLA w modelu dwuwymiarowym ITIL (typ zgloszenia x kategoria x skala)."""
    base_dir = data_dir or DATA_DIR
    policies = _load_json(base_dir / "sla_policies.json", {})

    if ticket_type == "Bezpieczeństwo":
        sec_policies = policies.get("_security_policies", {})
        sec_entry = sec_policies.get(
            affected_scope,
            {"sla_hours": 1, "default_priority": "Krytyczny", "escalation_team": "L3 SOC / CSIRT"},
        )
        return {
            "ticket_type": ticket_type,
            "category": category,
            "affected_scope": affected_scope,
            "sla_target_hours": sec_entry.get("sla_hours", 1),
            "recommended_priority": sec_entry.get("default_priority", "Krytyczny"),
            "escalation_team": sec_entry.get("escalation_team", "L3 SOC / CSIRT"),
        }

    if ticket_type == "Wniosek usługowy" and category != "Awaria krytyczna":
        sr_policies = policies.get("_service_request_policies", {})
        sr_entry = sr_policies.get(
            category,
            {"sla_hours": 24, "default_priority": "Niski", "escalation_team": "L1 Service Fulfillment"},
        )
        return {
            "ticket_type": ticket_type,
            "category": category,
            "affected_scope": affected_scope,
            "sla_target_hours": sr_entry.get("sla_hours", 24),
            "recommended_priority": sr_entry.get("default_priority", "Niski"),
            "escalation_team": sr_entry.get("escalation_team", "L1 Service Fulfillment"),
        }

    category_policy = policies.get(category, {})
    scope_entry = category_policy.get(
        affected_scope,
        category_policy.get(
            "pojedynczy_uzytkownik",
            {"sla_hours": 24, "default_priority": "Średni", "escalation_team": "L1 Helpdesk"},
        ),
    )
    return {
        "ticket_type": ticket_type,
        "category": category,
        "affected_scope": affected_scope,
        "sla_target_hours": scope_entry.get("sla_hours", 24),
        "recommended_priority": scope_entry.get("default_priority", "Średni"),
        "escalation_team": scope_entry.get("escalation_team", "L1 Helpdesk"),
    }


_BOUNDARY_CHARS = "A-Za-z0-9ĄĆĘŁŃÓŚŹŻąćęłńóśźż"


@lru_cache(maxsize=512)
def _compile_token_pattern(keyword: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![{_BOUNDARY_CHARS}]){re.escape(keyword)}(?![{_BOUNDARY_CHARS}])",
        flags=re.IGNORECASE,
    )


def _contains_token(haystack: str, keyword: str) -> bool:
    if not keyword:
        return False
    return _compile_token_pattern(keyword).search(haystack) is not None


def check_known_incidents(
    system_name: str,
    data_dir: Path | None = None,
    *,
    context_text: str = "",
    ticket_type: str = "Incydent",
) -> dict[str, Any]:
    """Sprawdza aktywne incydenty masowe powiazane z podana nazwa systemu i kontekstem awarii.

    Chroni przed falszywymi dopasowaniami ogolnych pakietow (np. 'Microsoft 365' przy problemie
    z makrami Excela nie odpala incydentu pocztowego 'Microsoft 365 Exchange') oraz wnioskow uslugowych.
    """
    if ticket_type == "Wniosek usługowy":
        return {"matched": False, "incidents": []}

    base_dir = data_dir or DATA_DIR
    incidents = _load_json(base_dir / "known_incidents.json", [])
    needle = system_name.strip().lower()
    ctx_lower = context_text.strip().lower()
    if not needle and not ctx_lower:
        return {"matched": False, "incidents": []}

    matches: list[dict[str, Any]] = []
    for inc in incidents:
        keywords = [str(k).strip().lower() for k in inc.get("keywords", []) if str(k).strip()]
        inc_system = str(inc.get("system", "")).strip().lower()

        exact_or_specific_sys = bool(
            needle
            and inc_system
            and (
                needle == inc_system
                or inc_system in needle
                or (needle not in _BROAD_SUITE_NAMES and len(needle) >= 4 and _contains_token(inc_system, needle))
            )
        )
        keyword_in_needle = bool(needle and any(_contains_token(needle, kw) for kw in keywords))
        # Kontekst uzywamy pomocniczo tylko wtedy, gdy co najmniej 2 slowa kluczowe incydentu wystepuja w tresci
        context_hits = sum(1 for kw in keywords if _contains_token(ctx_lower, kw)) if ctx_lower else 0

        if exact_or_specific_sys or keyword_in_needle or context_hits >= 2:
            matches.append(
                {
                    "incident_id": inc.get("incident_id", ""),
                    "system": inc.get("system", ""),
                    "status": inc.get("status", "Aktywny"),
                    "workaround": inc.get("workaround", ""),
                }
            )
    return {"matched": bool(matches), "incidents": matches}


def detect_emerging_incidents(
    results: list[TriageResult],
    *,
    min_tickets: int = 2,
    data_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Wykrywa w kolejce potencjalne nowe awarie masowe nieobecne jeszcze w known_incidents.json.

    Grupuje aktywne incydenty (z pominieciem wnioskow uslugowych i juz znanych incydentow)
    po znormalizowanej nazwie systemu/uslugi lub powtarzajacych sie kodach bledow, zwracajac
    klastry kwalifikujace sie do rejestracji jako Major Incident.
    """
    if min_tickets < 2:
        min_tickets = 2

    base_dir = data_dir or DATA_DIR
    existing = _load_json(base_dir / "known_incidents.json", [])
    existing_systems = {str(inc.get("system", "")).strip().lower() for inc in existing}

    clusters: dict[str, list[TriageResult]] = defaultdict(list)
    canonical_names: dict[str, str] = {}

    for res in results:
        if res.known_incident_match:
            continue
        if res.ticket_type == "Wniosek usługowy":
            continue
        # Ignoruj drobne jednostkowe usterki sprzetowe bez nazwy systemu sieciowego/aplikacyjnego
        if res.category == "Sprzęt" and not res.entities.system_name:
            continue

        sys_raw = res.entities.system_name.strip()
        err_raw = res.entities.error_code.strip()
        if sys_raw:
            key = sys_raw.lower()
            canonical_names.setdefault(key, sys_raw)
            clusters[key].append(res)
        elif err_raw:
            key = f"kod:{err_raw.lower()}"
            canonical_names.setdefault(key, f"Błąd {err_raw}")
            clusters[key].append(res)

    candidates: list[dict[str, Any]] = []
    seq = len(existing) + 1
    for key, group in clusters.items():
        if len(group) < min_tickets:
            continue
        sys_label = canonical_names[key]
        if key in existing_systems or sys_label.lower() in existing_systems:
            continue

        has_elevated = any(
            g.priority in {"Krytyczny", "Wysoki"} or g.entities.affected_scope != "pojedynczy_uzytkownik"
            for g in group
        )
        departments = sorted({g.department for g in group if g.department})
        # Wymagaj co najmniej 3 zgloszen ALBO >=2 zgloszen z podwyzszonym priorytetem / z roznych dzialow
        if len(group) < 3 and not (has_elevated or len(departments) >= 2):
            continue

        phrase_counter: Counter[str] = Counter()
        error_codes: list[str] = []
        for g in group:
            if g.entities.error_code and g.entities.error_code not in error_codes:
                error_codes.append(g.entities.error_code)
            for kp in g.azure_key_phrases:
                kp_clean = kp.strip().lower()
                if 3 <= len(kp_clean) <= 35:
                    phrase_counter[kp_clean] += 1

        suggested_keywords: list[str] = [sys_label.lower()]
        for ec in error_codes[:2]:
            if ec.lower() not in suggested_keywords:
                suggested_keywords.append(ec.lower())
        for phrase, _cnt in phrase_counter.most_common(4):
            if phrase not in suggested_keywords and len(suggested_keywords) < 5:
                suggested_keywords.append(phrase)

        best_prio = min((g.priority for g in group), key=lambda p: _PRIORITY_RANK.get(p, 99))
        candidates.append(
            {
                "suggested_incident_id": f"MI-2026-{40 + seq:03d}",
                "system": sys_label,
                "ticket_count": len(group),
                "ticket_ids": [g.ticket_id for g in group],
                "departments": departments,
                "error_codes": error_codes,
                "max_priority": best_prio,
                "keywords": suggested_keywords,
                "suggested_status": (
                    f"Aktywny - wykryto klaster {len(group)} powiązanych zgłoszeń "
                    f"({', '.join(departments[:3])})"
                ),
                "suggested_workaround": (
                    f"Trwa diagnostyka usługi {sys_label} przez zespół L2/L3; "
                    "połączono powiązane zgłoszenia w jeden incydent nadrzędny."
                ),
            }
        )
        seq += 1

    candidates.sort(key=lambda c: (-int(c["ticket_count"]), _PRIORITY_RANK.get(str(c["max_priority"]), 99)))
    return candidates


def register_known_incident(
    system: str,
    keywords: list[str],
    status: str,
    workaround: str,
    *,
    incident_id: str | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Rejestruje nowy incydent masowy w pliku known_incidents.json (z ochrona przed duplikatem)."""
    base_dir = data_dir or DATA_DIR
    path = base_dir / "known_incidents.json"
    incidents: list[dict[str, Any]] = _load_json(path, [])

    sys_clean = system.strip()
    for existing in incidents:
        if str(existing.get("system", "")).strip().lower() == sys_clean.lower():
            return existing

    new_id = incident_id or f"MI-2026-{41 + len(incidents):03d}"
    clean_keywords = [k.strip().lower() for k in keywords if k and k.strip()]
    if sys_clean.lower() not in clean_keywords:
        clean_keywords.insert(0, sys_clean.lower())

    entry = {
        "incident_id": new_id,
        "system": sys_clean,
        "status": status.strip() or "Aktywny",
        "keywords": clean_keywords,
        "workaround": workaround.strip() or "Trwa analiza zespołu utrzymania L2/L3.",
    }
    incidents.append(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(incidents, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return entry


def execute_tool_call(
    tool_name: str,
    raw_arguments: str | dict[str, Any],
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Uruchamia modul wiedzy po nazwie i zwraca wynik w formacie JSON-serializable."""
    if isinstance(raw_arguments, str):
        try:
            args = json.loads(raw_arguments) if raw_arguments.strip() else {}
        except json.JSONDecodeError:
            return {"error": "Niepoprawny JSON argumentow narzedzia."}
    else:
        args = dict(raw_arguments)

    if tool_name == "lookup_sla_policy":
        return lookup_sla_policy(
            category=str(args.get("category", "Oprogramowanie")),
            affected_scope=str(args.get("affected_scope", "pojedynczy_uzytkownik")),
            ticket_type=str(args.get("ticket_type", "Incydent")),
            data_dir=data_dir,
        )
    if tool_name == "check_known_incidents":
        return check_known_incidents(
            system_name=str(args.get("system_name", "")),
            context_text=str(args.get("context_text", "")),
            ticket_type=str(args.get("ticket_type", "Incydent")),
            data_dir=data_dir,
        )
    return {"error": f"Nieznane narzedzie: {tool_name}"}
