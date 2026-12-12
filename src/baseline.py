"""Lokalny klasyfikator heurystyczny (punkt odniesienia do porownania z chmura Azure AI)."""

from __future__ import annotations

from collections.abc import Callable
import re
import time
from pathlib import Path

from src.models import CONFIDENCE_REVIEW_THRESHOLD, ExtractedEntities, TicketInput, TriageResult
from src.pii import filter_and_redact_pii
from src.similarity import annotate_queue_duplicates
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

_SYSTEM_PATTERNS_LOWER: tuple[tuple[str, str], ...] = tuple((p, p.lower()) for p in _SYSTEM_PATTERNS)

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

_DEVICE_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat, flags=re.IGNORECASE) for pat in _DEVICE_PATTERNS
)
_ERROR_CODE_RE = re.compile(r"\b(?:ERR_[A-Z0-9_]+|0x[0-9A-Fa-f]{6,8}|HTTP\s*\d{3}|[45]\d{2})\b")


class LocalHeuristicClassifier:
    """Prosty klasyfikator oparty na slowach kluczowych i wyrazeniach regularnych.

    Sluzy wylacznie jako lokalny punkt odniesienia (baseline) w ewaluacji.
    """

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir

    def analyze_ticket(self, ticket: TicketInput) -> TriageResult:
        ticket.validate()
        started = time.perf_counter()
        raw_text = f"{ticket.title} {ticket.description}"
        full_text = f"{ticket.title.strip()}. {ticket.description.strip()}"
        text = raw_text.lower()

        best_category = "Oprogramowanie"
        best_hits = 0
        hits_by_cat: dict[str, int] = {}
        for category, keywords in _CATEGORY_KEYWORDS.items():
            hits = sum(1 for kw in keywords if kw in text)
            hits_by_cat[category] = hits
            if hits > best_hits:
                best_hits = hits
                best_category = category

        ranked_hits = sorted(hits_by_cat.values(), reverse=True)
        top1_h = ranked_hits[0] if ranked_hits else 0
        top2_h = ranked_hits[1] if len(ranked_hits) > 1 else 0
        if top1_h <= 0:
            conf_score = 0.30
        elif top1_h == 1 and top2_h == 0:
            conf_score = 0.58
        else:
            conf_score = round(
                min(0.85, 0.38 + 0.25 * ((top1_h - top2_h) / top1_h) + 0.20 * min(1.0, top1_h / 3.0)),
                2,
            )
        needs_review = conf_score < CONFIDENCE_REVIEW_THRESHOLD

        scope = "pojedynczy_uzytkownik"
        if any(p in text for p in ("cała firma", "wszyscy", "wszystkich działach")):
            scope = "cala_firma"
        elif any(p in text for p in ("cały dział", "kilka osób", "zespół")):
            scope = "dzial_lub_zespol"

        ticket_type = "Incydent"
        if any(w in text for w in ("ransomware", "phishing")):
            ticket_type = "Bezpieczeństwo"
        elif any(w in text for w in ("prośba", "w wolnej chwili", "nowy pracownik")):
            ticket_type = "Wniosek usługowy"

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
        for sys_cand, sys_lower in _SYSTEM_PATTERNS_LOWER:
            if sys_lower in text:
                system_name = sys_cand
                break

        error_match = _ERROR_CODE_RE.search(raw_text)
        error_code = error_match.group(0) if error_match else ""

        device = ""
        for pat in _DEVICE_REGEXES:
            m = pat.search(raw_text)
            if m:
                device = m.group(0)
                break

        sla_info = lookup_sla_policy(best_category, scope, data_dir=self.data_dir)
        inc_info = check_known_incidents(system_name, data_dir=self.data_dir)
        pii_res = filter_and_redact_pii(full_text, None)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="local_baseline",
            category=best_category,
            priority=priority,
            ticket_type=ticket_type,
            confidence_score=conf_score,
            needs_human_review=needs_review,
            entities=ExtractedEntities(
                system_name=system_name,
                error_code=error_code,
                device=device,
                affected_scope=scope,
            ),
            summary=f"[Baseline lokalny] Zgłoszenie w kategorii {best_category} (priorytet {priority}).",
            suggested_action=f"Przekazać do zespołu: {sla_info.get('escalation_team', 'L1 Helpdesk')}.",
            draft_reply="Dziękujemy za zgłoszenie. Zespół IT zajął się analizą problemu.",
            confidence_note="Klasyfikacja oparta wyłącznie o słowa kluczowe (wrażliwa na zaprzeczenia i fleksję).",
            pii_detected=pii_res.detected,
            pii_categories=pii_res.categories,
            redacted_text=pii_res.redacted_text,
            known_incident_match=bool(inc_info.get("matched", False)),
            sla_target_hours=sla_info.get("sla_target_hours"),
            escalation_team=str(sla_info.get("escalation_team", "L1 Helpdesk")),
            tool_calls=[],
            latency_ms=latency_ms,
            text_records_used=0,
            batch_size=1,
            estimated_cost_usd=0.0,
            cache_hit=False,
            model_name="local_heuristic_v1",
        )

    def analyze_tickets_batch(
        self,
        tickets: list[TicketInput],
        *,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> list[TriageResult]:
        out: list[TriageResult] = []
        total = len(tickets)
        for idx, t in enumerate(tickets, start=1):
            out.append(self.analyze_ticket(t))
            if progress_callback:
                progress_callback(idx, total)
        return annotate_queue_duplicates(out)
