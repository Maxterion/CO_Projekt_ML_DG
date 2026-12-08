"""Modele danych, stale domenowe i wyjatki aplikacji."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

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
    confidence_note: str = ""
    azure_sentiment: str = ""
    azure_sentiment_scores: dict[str, float] = field(default_factory=dict)
    azure_key_phrases: list[str] = field(default_factory=list)
    azure_entities: list[dict[str, Any]] = field(default_factory=list)
    pii_detected: bool = False
    known_incident_match: bool = False
    sla_target_hours: int | None = None
    escalation_team: str = ""
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    latency_ms: float = 0.0
    text_records_used: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    cache_hit: bool = False
    model_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["entities"] = self.entities.to_dict()
        data["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        return data
