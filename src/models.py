"""Modele danych, stale domenowe i wyjatki aplikacji."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CONFIDENCE_REVIEW_THRESHOLD: float = 0.65

CATEGORIES: tuple[str, ...] = (
    "Dostępy i konta",
    "Sieć i VPN",
    "Sprzęt",
    "Oprogramowanie",
    "Awaria krytyczna",
)

PRIORITIES: tuple[str, ...] = (
    "Krytyczny",
    "Wysoki",
    "Średni",
    "Niski",
)

TICKET_TYPES: tuple[str, ...] = (
    "Incydent",
    "Wniosek usługowy",
    "Bezpieczeństwo",
)

VARIANTS: tuple[str, ...] = (
    "azure_language_sla_hybrid",
    "azure_language_standard",
    "local_baseline",
)


class AppInputError(ValueError):
    """Blad danych wejsciowych podanych przez uzytkownika."""


class AzureConfigurationError(RuntimeError):
    """Brakujaca lub niepoprawna konfiguracja polaczenia z Azure."""


class AzureAuthError(RuntimeError):
    """Blad uwierzytelniania (np. niepoprawny klucz API lub brak uprawnien)."""


class AzureRateLimitError(RuntimeError):
    """Przekroczony limit zapytan (HTTP 429) lub kwoty uslugi Azure."""


class AzureServiceError(RuntimeError):
    """Przejsciowy lub techniczny blad po stronie uslugi Azure AI."""


@dataclass(frozen=True)
class TicketInput:
    """Pojedyncze zgloszenie IT przekazane do analizy."""

    ticket_id: str
    title: str
    description: str
    department: str = "Nieokreślony"

    def validate(self) -> None:
        if not self.title or not self.title.strip():
            raise AppInputError("Tytuł zgłoszenia nie może być pusty.")
        if not self.description or not self.description.strip():
            raise AppInputError("Opis zgłoszenia nie może być pusty.")
        if len(self.title) > 300:
            raise AppInputError("Tytuł zgłoszenia przekracza limit 300 znaków.")
        if len(self.description) > 5000:
            raise AppInputError("Opis zgłoszenia przekracza limit 5000 znaków.")


@dataclass
class ExtractedEntities:
    """Ustrukturyzowane pola wyodrebnione z tresci zgloszenia."""

    system_name: str = ""
    error_code: str = ""
    device: str = ""
    affected_scope: str = "pojedynczy_uzytkownik"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ToolCallRecord:
    """Slad wywolania wewnetrznego kroku lub modulu wiedzy (SLA / Incydenty / Azure Task)."""

    tool_name: str
    arguments: dict[str, Any]
    result: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TriageResult:
    """Pelny wynik analizy i klasyfikacji pojedynczego zgloszenia."""

    ticket_id: str
    title: str
    department: str
    variant: str
    category: str
    priority: str
    entities: ExtractedEntities
    summary: str
    suggested_action: str
    draft_reply: str
    ticket_type: str = "Incydent"
    confidence_score: float = 0.85
    needs_human_review: bool = False
    confidence_note: str = ""
    duplicate_of: str = ""
    similarity_score: float = 0.0
    azure_sentiment: str = ""
    azure_sentiment_scores: dict[str, float] = field(default_factory=dict)
    azure_key_phrases: list[str] = field(default_factory=list)
    azure_entities: list[dict[str, Any]] = field(default_factory=list)
    pii_detected: bool = False
    pii_categories: list[str] = field(default_factory=list)
    redacted_text: str = ""
    known_incident_match: bool = False
    sla_target_hours: int | None = None
    escalation_team: str = ""
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    latency_ms: float = 0.0
    text_records_used: int = 0
    batch_size: int = 1
    estimated_cost_usd: float = 0.0
    cache_hit: bool = False
    model_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["entities"] = self.entities.to_dict()
        data["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        return data

    @classmethod
    def from_dict(
        cls,
        item: dict[str, Any],
        *,
        ticket: TicketInput | None = None,
        cache_hit: bool | None = None,
    ) -> TriageResult:
        raw_ent = item.get("entities") or {}
        entities = ExtractedEntities(
            system_name=str(raw_ent.get("system_name", "")),
            error_code=str(raw_ent.get("error_code", "")),
            device=str(raw_ent.get("device", "")),
            affected_scope=str(raw_ent.get("affected_scope", "pojedynczy_uzytkownik")),
        )
        tcs = [
            ToolCallRecord(
                tool_name=str(tc.get("tool_name", "")),
                arguments=dict(tc.get("arguments", {})),
                result=dict(tc.get("result", {})),
            )
            for tc in item.get("tool_calls", [])
        ]
        raw_conf = float(item.get("confidence_score", 0.85))
        raw_review = item.get("needs_human_review")
        needs_review = (
            bool(raw_review)
            if raw_review is not None
            else (raw_conf < CONFIDENCE_REVIEW_THRESHOLD)
        )
        return cls(
            ticket_id=ticket.ticket_id if ticket else str(item.get("ticket_id", "")),
            title=ticket.title if ticket else str(item.get("title", "")),
            department=ticket.department if ticket else str(item.get("department", "Nieokreślony")),
            variant=str(item.get("variant", "local_baseline")),
            category=str(item.get("category", "Oprogramowanie")),
            priority=str(item.get("priority", "Średni")),
            ticket_type=str(item.get("ticket_type", "Incydent")),
            confidence_score=raw_conf,
            needs_human_review=needs_review,
            duplicate_of=str(item.get("duplicate_of", "")),
            similarity_score=float(item.get("similarity_score", 0.0)),
            entities=entities,
            summary=str(item.get("summary", "")),
            suggested_action=str(item.get("suggested_action", "")),
            draft_reply=str(item.get("draft_reply", "")),
            confidence_note=str(item.get("confidence_note", "")),
            azure_sentiment=str(item.get("azure_sentiment", "")),
            azure_sentiment_scores=dict(item.get("azure_sentiment_scores", {})),
            azure_key_phrases=list(item.get("azure_key_phrases", [])),
            azure_entities=list(item.get("azure_entities", [])),
            pii_detected=bool(item.get("pii_detected", False)),
            pii_categories=list(item.get("pii_categories", [])),
            redacted_text=str(item.get("redacted_text", "")),
            known_incident_match=bool(item.get("known_incident_match", False)),
            sla_target_hours=item.get("sla_target_hours"),
            escalation_team=str(item.get("escalation_team", "")),
            tool_calls=tcs,
            latency_ms=float(item.get("latency_ms", 0.0)),
            text_records_used=int(item.get("text_records_used", 0)),
            batch_size=int(item.get("batch_size", 1)),
            estimated_cost_usd=float(item.get("estimated_cost_usd", 0.0)),
            cache_hit=bool(item.get("cache_hit", False)) if cache_hit is None else cache_hit,
            model_name=str(item.get("model_name", "")),
        )
