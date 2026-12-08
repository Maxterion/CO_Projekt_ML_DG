"""Lokalny klasyfikator heurystyczny (punkt odniesienia do porownania z chmura Azure AI)."""

from __future__ import annotations

import re
import time
from pathlib import Path

from src.models import ExtractedEntities, TicketInput, TriageResult
from src.tools import check_known_incidents, lookup_sla_policy

_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Awaria krytyczna": (
        "cała firma",
        "wszyscy użytkownicy",
        "cały dział",
        "padł serwer",
        "ransomware",
        "masowa awaria",
        "przestój",
        "nikt nie może",
    ),
    "Sieć i VPN": (
        "vpn",
        "wi-fi",
        "wifi",
        "anyconnect",
        "forticlient",
        "internet",
        "dns",
        "sieć",
        "sieci",
        "brak połączenia",
        "rozłącza",
    ),
    "Dostępy i konta": (
        "hasło",
        "hasła",
        "mfa",
        "authenticator",
        "zablokowane konto",
        "uprawnienia",
        "dostęp",
        "sso",
        "logowanie",
        "active directory",
    ),
    "Sprzęt": (
        "laptop",
        "monitor",
        "drukarka",
        "stacja dokująca",
        "klawiatura",
        "myszka",
        "bateria",
        "zasilacz",
        "ekran",
        "skaner",
        "usb",
    ),
    "Oprogramowanie": (
        "outlook",
        "teams",
        "excel",
        "word",
        "erp",
        "comarch",
        "sap",
        "jira",
        "licencja",
        "aktualizacja",
        "instalacja",
        "aplikacja",
    ),
}

_SYSTEM_PATTERNS: tuple[str, ...] = (
    "Microsoft 365",
    "Outlook",
    "Teams",
    "Comarch ERP Optima",
    "Comarch ERP",
    "SAP",
    "Jira",
    "Cisco AnyConnect",
    "FortiClient",
    "Active Directory",
    "SSO",
    "VPN",
    "Excel",
    "SharePoint",
)

_DEVICE_PATTERNS: tuple[str, ...] = (
    r"Dell\s+Latitude\s+\d+",
    r"Lenovo\s+ThinkPad\s+[A-Za-z0-9]+",
    r"HP\s+LaserJet\s*[A-Za-z0-9]*",
    r"drukark[aąie]\s+[A-Za-z0-9\-]+",
    r"monitor\s+[A-Za-z0-9\-]+",
    r"laptop",
    r"telefon\s+służbowy",
    r"stacja\s+dokująca",
)


class LocalHeuristicClassifier:
    """Prosty klasyfikator oparty na slowach kluczowych i wyrazeniach regularnych.

    Sluzy wylacznie jako lokalny punkt odniesienia (baseline) w ewaluacji.
    """

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir

    def analyze_ticket(self, ticket: TicketInput) -> TriageResult:
        ticket.validate()
        started = time.perf_counter()
        text = f"{ticket.title} {ticket.description}".lower()

        best_category = "Oprogramowanie"
        best_hits = 0
        for category, keywords in _CATEGORY_KEYWORDS.items():
            hits = sum(1 for kw in keywords if kw in text)
            if hits > best_hits:
                best_hits = hits
                best_category = category

        scope = "pojedynczy_uzytkownik"
        if any(p in text for p in ("cała firma", "wszyscy", "wszystkich działach")):
            scope = "cala_firma"
        elif any(p in text for p in ("cały dział", "kilka osób", "zespół")):
            scope = "dzial_lub_zespol"

        priority = "Średni"
        if best_category == "Awaria krytyczna" or scope == "cala_firma":
            priority = "Krytyczny"
        elif scope == "dzial_lub_zespol" or any(
            w in text for w in ("pilne", "blokuje pracę", "awaria", "nie uruchamia się")
        ):
            priority = "Wysoki"
        elif any(w in text for w in ("prośba", "w wolnej chwili", "nowy pracownik", "pytanie")):
            priority = "Niski"

        system_name = ""
        for sys_cand in _SYSTEM_PATTERNS:
            if sys_cand.lower() in text:
                system_name = sys_cand
                break

        error_match = re.search(
            r"\b(?:ERR_[A-Z0-9_]+|0x[0-9A-Fa-f]{6,8}|HTTP\s*\d{3}|[45]\d{2})\b",
            f"{ticket.title} {ticket.description}",
        )
        error_code = error_match.group(0) if error_match else ""

        device = ""
        for pat in _DEVICE_PATTERNS:
            m = re.search(pat, f"{ticket.title} {ticket.description}", flags=re.IGNORECASE)
            if m:
                device = m.group(0)
                break

        sla_info = lookup_sla_policy(best_category, scope, data_dir=self.data_dir)
        inc_info = check_known_incidents(system_name, data_dir=self.data_dir)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="local_baseline",
            category=best_category,
            priority=priority,
            entities=ExtractedEntities(
                system_name=system_name,
                error_code=error_code,
                device=device,
                affected_scope=scope,
            ),
            summary=f"[Baseline lokalny] Zgłoszenie w kategorii {best_category} (priorytet {priority}).",
            suggested_action=f"Przekazać do zespołu: {sla_info.get('escalation_team', 'L1 Helpdesk')}.",
            draft_reply="Dziękujemy za zgłoszenie. Zespół IT zajął się analizą problemu.",
            confidence_note="Klasyfikacja oparta wyłącznie o słowa kluczowe (wrażliwa na zaprzeczenia).",
            known_incident_match=bool(inc_info.get("matched", False)),
            sla_target_hours=sla_info.get("sla_target_hours"),
            tool_calls=[],
            latency_ms=latency_ms,
            prompt_tokens=0,
            completion_tokens=0,
            estimated_cost_usd=0.0,
            cache_hit=False,
            model_name="local_heuristic_v1",
        )
