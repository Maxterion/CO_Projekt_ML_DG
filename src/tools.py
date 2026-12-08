"""Lokalne narzedzia (Function Calling) dla asystenta triage Helpdesk IT."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.config import DATA_DIR

TRIAGE_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "lookup_sla_policy",
            "description": (
                "Zwraca docelowy czas reakcji SLA (w godzinach), reguly eskalacji oraz "
                "rekomendowany priorytet dla danej kategorii zgloszenia i skali problemu."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": [
                            "Dostępy i konta",
                            "Sieć i VPN",
                            "Sprzęt",
                            "Oprogramowanie",
                            "Awaria krytyczna",
                        ],
                        "description": "Kategoria zgloszenia IT.",
                    },
                    "affected_scope": {
                        "type": "string",
                        "enum": [
                            "pojedynczy_uzytkownik",
                            "dzial_lub_zespol",
                            "cala_firma",
                        ],
                        "description": "Zakres oddzialywania problemu.",
                    },
                },
                "required": ["category", "affected_scope"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_known_incidents",
            "description": (
                "Sprawdza, czy dla wskazanego systemu, uslugi lub narzedzia trwa obecnie "
                "znana awaria lub okno serwisowe."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "system_name": {
                        "type": "string",
                        "description": "Nazwa systemu, aplikacji lub uslugi (np. VPN, ERP, Exchange, SSO).",
                    }
                },
                "required": ["system_name"],
            },
        },
    },
]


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
) -> dict[str, Any]:
    """Odczytuje polityke SLA dla kategorii i zakresu oddzialywania."""
    base_dir = data_dir or DATA_DIR
    policies = _load_json(base_dir / "sla_policies.json", {})
    category_policy = policies.get(category, {})
    scope_entry = category_policy.get(
        affected_scope,
        category_policy.get("pojedynczy_uzytkownik", {"sla_hours": 24, "default_priority": "Średni", "escalation_team": "L1 Helpdesk"}),
    )
    return {
        "category": category,
        "affected_scope": affected_scope,
        "sla_target_hours": scope_entry.get("sla_hours", 24),
        "recommended_priority": scope_entry.get("default_priority", "Średni"),
        "escalation_team": scope_entry.get("escalation_team", "L1 Helpdesk"),
    }


def check_known_incidents(
    system_name: str,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Sprawdza aktywne incydenty masowe powiazane z podana nazwa systemu."""
    base_dir = data_dir or DATA_DIR
    incidents = _load_json(base_dir / "known_incidents.json", [])
    needle = system_name.strip().lower()
    if not needle:
        return {"matched": False, "incidents": []}

    matches: list[dict[str, Any]] = []
    for inc in incidents:
        keywords = [str(k).lower() for k in inc.get("keywords", [])]
        inc_system = str(inc.get("system", "")).lower()
        if needle in inc_system or inc_system in needle or any(kw in needle or needle in kw for kw in keywords):
            matches.append(
                {
                    "incident_id": inc.get("incident_id", ""),
                    "system": inc.get("system", ""),
                    "status": inc.get("status", "Aktywny"),
                    "workaround": inc.get("workaround", ""),
                }
            )
    return {"matched": bool(matches), "incidents": matches}


def execute_tool_call(
    tool_name: str,
    raw_arguments: str | dict[str, Any],
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Uruchamia narzedzie wybrane przez model i zwraca wynik w formacie JSON-serializable."""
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
            data_dir=data_dir,
        )
    if tool_name == "check_known_incidents":
        return check_known_incidents(
            system_name=str(args.get("system_name", "")),
            data_dir=data_dir,
        )
    return {"error": f"Nieznane narzedzie: {tool_name}"}
