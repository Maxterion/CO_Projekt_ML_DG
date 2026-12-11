"""Klient Azure AI Language (REST API) z batchingiem, rownolegloscia, Retry-After, cache cloud_nlp, PII i triage ITIL 2D."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import requests

from src.config import (
    AzureLanguageSettings,
    DEFAULT_CACHE_PATH,
    DEFAULT_USAGE_PATH,
    F0_MONTHLY_RECORD_LIMIT,
)
from src.models import (
    CONFIDENCE_REVIEW_THRESHOLD,
    AzureAuthError,
    AzureRateLimitError,
    AzureServiceError,
    ExtractedEntities,
    TicketInput,
    ToolCallRecord,
    TriageResult,
)
from src.pii import filter_and_redact_pii, scrub_text_with_known_pii
from src.retry_cache import (
    F0UsageTracker,
    ResponseCache,
    count_azure_text_records,
    parse_retry_after_seconds,
    retry_with_backoff,
)
from src.similarity import annotate_queue_duplicates
from src.tools import check_known_incidents, lookup_sla_policy


class _TransientAzureError(Exception):
    """Wewnetrzny wyjatek dla bledow kwalifikujacych sie do retry z backoffem i Retry-After."""

    def __init__(self, message: str, *, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


# Oficjalne limity liczby dokumentow w pojedynczym synchronicznym zapytaniu :analyze-text (2023-04-01)
_TASK_MAX_BATCH_SIZE: dict[str, int] = {
    "SentimentAnalysis": 10,
    "KeyPhraseExtraction": 10,
    "EntityRecognition": 5,
    "PiiEntityRecognition": 5,
}

_NEGATION_CLAUSE_RE = re.compile(
    r"(?:(?:nie\s+chodzi\s+o|nie\s+jest\s+to\s+problem\s+z)\s+[^,\.;]+(?:,\s*|\s+)(?:tylko|lecz|ale)\s*"
    r"|[^,\.;]*?\b(?:zmieniłem\s+poprawnie|działa\s+poprawnie),\s*(?:ale|lecz|natomiast)\s*)",
    flags=re.IGNORECASE,
)

_SECURITY_TERMS: tuple[str, ...] = (
    "ransomware",
    "phishing",
    "szyfrowania plików",
    "szyfrowanie plików",
    ".locked",
    "żądaniem okupu",
    "żądanie okupu",
    "izolacja sieci",
    "wyciek danych",
    "malware",
)

_SERVICE_REQUEST_CUES: tuple[str, ...] = (
    "prośba o ",
    "proszę o ",
    "prosimy o ",
    "wniosek o ",
    "utworzenie konta",
    "założenie konta",
    "nowego konta",
    "dla nowej osoby",
    "dla nowego stażysty",
    "nowy pracownik",
    "zmiana nazwiska",
    "zmienił nazwisko",
    "po zmianie stanowiska",
    "po zakończeniu umowy",
    "dezaktywację konta",
    "usunięcie uprawnień",
    "rozszerzenia roli",
    "tymczasowego dostępu",
    "na czas audytu",
    "chcemy uruchomić nowy",
    "utworzenie aliasu",
    "konfiguracja klienta",
    "konfiguracja poczty",
    "ustawienie profilu",
    "drugi monitor",
    "przeniesienie gniazdka",
    "jednorazowego zgrania",
    "potrzebuję wyjątku",
    "w wolnej chwili",
    "w wolnym terminie",
    "zgłoszenie nie jest pilne",
    "na za dwa tygodnie",
)

_ACTIVE_FAILURE_CUES: tuple[str, ...] = (
    "nie działa",
    "nie mogę",
    "nie można",
    "nie uruchamia",
    "nie włącza",
    "nie pobiera",
    "nie reaguje",
    "nie słyszę",
    "nie słyszą",
    "nie widzą",
    "nie widzę",
    "nie odpowiada",
    "nie przechodzą",
    "nie łączy",
    "nie paruje",
    "nie ładuje",
    "nie cofa",
    "błąd",
    "403 forbidden",
    "komunikat 403",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "błąd 500",
    "błąd 503",
    "błąd 504",
    "0x8",
    "0xc",
    "err_",
    "aadsts",
    "pkcs11",
    "wsaetimedout",
    "saml_",
    "dns_probe",
    "odmowa dostępu",
    "zablokowane",
    "zablokowana",
    "wygaśnięciu licencji",
    "wygaśnięcie",
    "zrywa",
    "rozłącza",
    "tracą",
    "utraciły",
    "zawiesza",
    "mrozi się",
    "zamyka się",
    "zacina",
    "migotanie",
    "gaśnie",
    "wyje",
    "pęknięt",
    "uszkodzon",
    "zniszczon",
    "przetarty",
    "przerywa ładowanie",
    "spadł",
    "upadł",
    "zalaniu",
    "zgubiłem",
    "brak internetu",
    "brak połączenia",
    "brak dostępu",
    "brak głosu",
    "brak dźwięku",
    "brak zasięgu",
    "brak licencji",
    "przekroczony limit",
    "przepełniona",
)

_EXPLICIT_DEFERRAL_CUES: tuple[str, ...] = (
    "w wolnej chwili",
    "w wolnym terminie",
    "na za dwa tygodnie",
    "zgłoszenie nie jest pilne",
)

_CATEGORY_WEIGHTS: dict[str, tuple[tuple[str, int], ...]] = {
    "Awaria krytyczna": (
        ("cała firma", 5),
        ("w całej firmie", 5),
        ("dla całej firmy", 5),
        ("cały dział", 4),
        ("w całym dziale", 5),
        ("cały zespół", 3),
        ("w całym zespole", 4),
        ("wszyscy pracownicy w centrali", 6),
        ("wszyscy pracownicy zdalni", 5),
        ("wszyscy użytkownicy", 5),
        ("nikt w firmie", 5),
        ("nikt nie może", 4),
        ("wszystkie stanowiska", 4),
        ("masowe wylogowania", 5),
        ("masowy problem", 5),
        ("ransomware", 6),
        ("phishing", 6),
        ("szyfrowani", 6),
        (".locked", 6),
        ("izolacja sieci", 5),
        ("żądaniem okupu", 6),
        ("kilka działów", 5),
        ("padł serwer", 5),
        ("przestały odpowiadać", 4),
        ("całkowity brak", 4),
        ("praca działu stoi", 5),
        ("magazyn stoi", 5),
        ("nie przechodzą żadne maile", 5),
    ),
    "Sieć i VPN": (
        ("vpn", 4),
        ("anyconnect", 4),
        ("forticlient", 4),
        ("wi-fi", 4),
        ("wifi", 4),
        ("sieć", 3),
        ("sieci", 3),
        ("gniazdka sieciowego", 4),
        ("patchcord", 4),
        ("ethernet", 4),
        ("tunel", 4),
        ("ipsec", 4),
        ("dns", 3),
        ("bramką", 3),
        ("bramki", 3),
        ("bramce vpn", 4),
        ("router", 4),
        ("internetu", 3),
        ("internet", 3),
        ("err_connection_timed_out", 4),
        ("err_network_changed", 4),
        ("dns_probe", 4),
    ),
    "Dostępy i konta": (
        ("hasło", 3),
        ("hasła", 3),
        ("mfa", 4),
        ("authenticator", 4),
        ("uprawnie", 4),
        ("dostępu", 3),
        ("dostęp", 3),
        ("odblokowanie konta", 5),
        ("odblokowanie portu", 4),
        ("zablokowane", 4),
        ("nowego konta", 5),
        ("utworzenie konta", 5),
        ("założenie konta", 5),
        ("dezaktywacj", 5),
        ("zmiana nazwiska", 4),
        ("alias", 4),
        ("active directory", 4),
        ("bitlocker", 4),
        ("klucz odzyskiwania", 4),
        ("erecruiter", 4),
        ("portalu bankowym", 4),
        ("sso", 4),
        ("saml_", 4),
        ("403 forbidden", 4),
        ("odmowa dostępu", 4),
        ("aadsts50053", 5),
        ("grupy uprawnień", 4),
    ),
    "Sprzęt": (
        ("laptop", 3),
        ("komputer stacjonarny", 4),
        ("komputerze stacjonarnym", 4),
        ("optiplex", 4),
        ("wentylator", 5),
        ("mysz", 4),
        ("scroll", 4),
        ("drukark", 4),
        ("podajnik", 4),
        ("niszczark", 5),
        ("monitor", 3),
        ("hdmi", 3),
        ("stacja dokująca", 4),
        ("stacji dokującej", 4),
        ("port ładowania", 4),
        ("gniazdo usb", 4),
        ("klawiatur", 4),
        ("klawisz", 3),
        ("matryc", 4),
        ("pęknięty ekran", 5),
        ("zasilacz", 4),
        ("bateri", 3),
        ("terminal", 3),
        ("czytnik", 4),
        ("skaner", 4),
        ("ipad", 2),
        ("tablet", 3),
        ("gładzik", 4),
    ),
    "Oprogramowanie": (
        ("outlook", 3),
        ("teams", 3),
        ("excel", 3),
        ("word", 3),
        ("płatnik", 4),
        ("sap gui", 4),
        ("sap", 3),
        ("szafir", 4),
        ("zendesk", 4),
        ("adobe", 4),
        ("creative cloud", 4),
        ("acrobat", 4),
        ("davinci resolve", 4),
        ("zoom", 4),
        ("chrome", 3),
        ("comarch", 3),
        ("jira", 2),
        ("aktualizacj", 3),
        ("instalacj", 4),
        ("aplikacj", 2),
        ("program", 2),
        ("pakietu", 3),
        ("makr", 3),
        ("wtyczk", 3),
        ("licencj", 4),
        ("skrzynce pocztowej", 3),
        ("0x80070005", 4),
        ("0xc0000005", 4),
        ("0x800ccc0e", 4),
        ("pkcs11", 4),
        ("wsaetimedout", 3),
    ),
}

# Konkretne nazwy systemow/produktow programowych (sprawdzane przed ogolnymi protokolami)
_SPECIFIC_SYSTEMS: tuple[str, ...] = (
    "Comarch ERP Optima",
    "Comarch ERP",
    "Cisco AnyConnect",
    "Microsoft Teams",
    "Active Directory",
    "Adobe Creative Cloud",
    "Adobe Acrobat Pro",
    "DaVinci Resolve",
    "Power BI",
    "eRecruiter",
    "FortiClient",
    "SAP GUI",
    "SharePoint",
    "Exchange",
    "Outlook",
    "Excel",
    "Microsoft 365",
    "BitLocker",
    "Jira",
    "Zendesk",
    "Płatnik",
    "Szafir",
    "Zoom",
    "Chrome",
    "WMS",
    "ERP",
    "CRM",
)

_PROTOCOL_SYSTEMS: tuple[str, ...] = (
    "IPSec",
    "Wi-Fi",
    "Ethernet",
    "VoIP",
    "DNS",
    "SSO",
    "VPN",
)

_HARDWARE_BRAND_WORDS: tuple[str, ...] = (
    "gniazd",
    "komputer",
    "optiplex",
    "laptop",
    "dell",
    "latitude",
    "lenovo",
    "thinkpad",
    "hp",
    "elitebook",
    "laserjet",
    "drukark",
    "mysz",
    "logitech",
    "monitor",
    "iiyama",
    "stacj",
    "wd19",
    "zasilacz",
    "kabel",
    "patchcord",
    "bateri",
    "skaner",
    "zebra",
    "klawiatur",
    "ipad",
    "iphone",
    "samsung",
    "galaxy",
    "tablet",
    "słuchaw",
    "jabra",
    "telefon",
    "terminal",
    "niszczark",
    "fellowes",
    "wentylator",
    "czytnik",
    "rfid",
    "gładzik",
    "skrzynk",
    "usr-",
)

# Wzorce urzadzen z opcjonalna forma kanoniczna (gdy w tekscie wystepuje fleksja dopełniacza/miejscownika)
_DEVICE_PATTERNS: tuple[tuple[str, str | None], ...] = (
    (r"laptop(?:ie|a)?\s+(Dell\s+Latitude\s+\d+)", r"laptop \1"),
    (r"laptop(?:ie|a)?\s+(Lenovo\s+ThinkPad\s+[A-Za-z0-9]+)", r"laptop \1"),
    (r"stacj[aęi]\s+dokując[aąej]+\s+Dell\s+WD19", "stacja dokująca Dell WD19"),
    (r"drukark[aąie]\s+(?:sieciow[aąie]\s+)?(HP\s+LaserJet\s*[A-Za-z0-9]*)", r"drukarka \1"),
    (r"zasilacz(?:a)?\s+(?:\d+W\s+)?do\s+(?:laptopa\s+)?HP\s+EliteBook", "zasilacz HP EliteBook"),
    (r"zasilacz(?:a)?\s+do\s+czytnika\s+RFID", "zasilacz czytnika RFID"),
    (r"mysz(?:ka|ce|ki)\s+Logitech", "myszka Logitech"),
    (r"słuchaw(?:ek|kach|ki)\s+Jabra", None),
    (r"skaner(?:a)?\s+(?:kodów\s+kreskowych\s+)?Zebra(?:\s+[A-Za-z0-9]+)?", None),
    (r"monitor(?:ze|a)?\s+iiyama(?:\s+\d+\s*cali)?", None),
    (r"niszczark[aąie]\s+(?:biurow[aąie]\s+)?Fellowes", None),
    (r"jednostka\s+Dell\s+OptiPlex", None),
    (r"table(?:t|cie)\s+(?:magazynow(?:y|ym)\s+)?Samsung\s+Galaxy\s+Tab", None),
    (r"telefon(?:ie|u)?\s+służbow(?:y|ym|ego)(?:\s+iPhone\s+\d+)?", "telefon służbowy"),
    (r"terminal(?:a|u|em)?\s+(?:kasow(?:y|ego|ym)|na\s+bramce\s+wydań)", "terminal kasowy"),
    (r"iPad\s+Pro", "iPad Pro"),
    (r"iPhone\s+\d+", None),
    (r"HP\s+EliteBook", None),
    (r"Dell\s+Latitude\s+\d+", None),
    (r"Lenovo\s+ThinkPad\s+[A-Za-z0-9]+", None),
)

_ERROR_CODE_REGEX = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"NET::ERR_[A-Z0-9_]+"
    r"|ERR_[A-Z0-9_]+"
    r"|PKCS11_ERR_[A-Z0-9_]+"
    r"|DNS_PROBE_[A-Z0-9_]+"
    r"|SAML_[A-Z0-9_]+"
    r"|AADSTS\d+"
    r"|WSAETIMEDOUT"
    r"|0x[0-9A-Fa-f]{6,8}"
    r"|HTTP\s*[45]\d{2}"
    r"|(?<=\bbłąd\s)-[0-9]{3}\b"
    r"|(?<=\bcertyfikatu\s)-[0-9]{3}\b"
    r"|(?<=\bkod\s)-[0-9]{3}\b"
    r"|[45]0[0-4]"
    r")(?![A-Za-z0-9_])",
    flags=re.IGNORECASE,
)


def _find_earliest_system(text: str, candidates: tuple[str, ...]) -> str:
    best_cand = ""
    best_pos = len(text) + 1
    for cand in candidates:
        pattern = r"(?<![A-Za-z0-9ĄĆĘŁŃÓŚŹŻąćęłńóśźż])" + re.escape(cand) + r"(?![A-Za-z0-9ĄĆĘŁŃÓŚŹŻąćęłńóśźż])"
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            pos = m.start()
            if pos < best_pos or (pos == best_pos and len(cand) > len(best_cand)):
                best_pos = pos
                best_cand = cand
    return best_cand


def _detect_ticket_type(title_low: str, text_no_neg: str) -> str:
    combined = f"{title_low} {text_no_neg}"
    if any(sec in combined for sec in _SECURITY_TERMS):
        return "Bezpieczeństwo"

    has_request_cue = any(cue in combined for cue in _SERVICE_REQUEST_CUES)
    has_failure_cue = any(fail in combined for fail in _ACTIVE_FAILURE_CUES)
    has_explicit_deferral = any(defn in combined for defn in _EXPLICIT_DEFERRAL_CUES)

    if has_request_cue and (not has_failure_cue or has_explicit_deferral):
        return "Wniosek usługowy"
    return "Incydent"


def _detect_affected_scope(scope_source: str) -> str:
    branch_or_dept_cues = (
        "w oddziale",
        "cały oddział",
        "biura w ",
        "w biurze przy",
        "wszystkie stanowiska w oddziale",
        "cały dział",
        "w całym dziale",
        "całego działu",
        "cały zespół",
        "w całym zespole",
        "całego zespołu",
        "dla całego zespołu",
        "cała hala",
        "na całej hali",
        "wszystkich liniach",
        "linii pakujących",
        "liniach pakujących",
        "wszystkie 15 osób",
        "wszystkich osób",
        "operatorów wózka",
        "trzech komputerach",
        "w sali konferencyjnej",
    )
    explicit_company_cues = (
        "cała firma",
        "w całej firmie",
        "dla całej firmy",
        "nikt w firmie",
        "wszystkich działach",
        "kilka działów",
        "w centrali i oddziałach",
        "wszyscy pracownicy zdalni",
        "wszystkich pracowników zdalnych",
        "wszystkich użytkowników",
        "wszyscy użytkownicy",
    )

    if any(k in scope_source for k in explicit_company_cues):
        return "cala_firma"

    has_branch_or_dept = any(k in scope_source for k in branch_or_dept_cues)
    if "wszyscy pracownicy" in scope_source and not has_branch_or_dept:
        return "cala_firma"

    if has_branch_or_dept:
        return "dzial_lub_zespol"

    return "pojedynczy_uzytkownik"


def _compute_cloud_confidence(
    scores: dict[str, int],
    *,
    entities: ExtractedEntities,
    key_phrases: list[str],
    azure_entities: list[dict[str, Any]],
    known_match: bool,
    saturation_points: float = 22.0,
) -> tuple[float, bool]:
    """Oblicza skalibrowany wskaznik pewnosci klasyfikacji [0.30..0.99] oraz flage needs_human_review."""
    ranked = sorted(scores.values(), reverse=True)
    top1 = ranked[0] if ranked else 0
    top2 = ranked[1] if len(ranked) > 1 else 0

    if top1 <= 0:
        # Brak trafien domenowych -> zastosowano domyslny fallback kategorii
        return 0.35, True

    margin_ratio = (top1 - top2) / top1
    strength = min(1.0, top1 / saturation_points)

    cloud_bonus = 0.0
    if key_phrases:
        cloud_bonus += 0.04
    if entities.system_name or entities.error_code or entities.device:
        cloud_bonus += 0.04
    if known_match:
        cloud_bonus += 0.04
    elif azure_entities:
        avg_ner_conf = sum(float(e.get("confidenceScore", 0.75)) for e in azure_entities) / len(azure_entities)
        if avg_ner_conf >= 0.80:
            cloud_bonus += 0.03

    raw_conf = 0.42 + 0.30 * margin_ratio + 0.18 * strength + cloud_bonus
    conf = round(min(0.99, max(0.30, raw_conf)), 2)
    return conf, (conf < CONFIDENCE_REVIEW_THRESHOLD)


class AzureLanguageTriageClient:
    """Klient Azure AI Language z obsluga batchingu dokumentow, rownoleglosci zadan, Retry-After i cache cloud_nlp."""

    def __init__(
        self,
        settings: AzureLanguageSettings,
        *,
        session: requests.Session | None = None,
        cache: ResponseCache | None = None,
        usage_tracker: F0UsageTracker | None = None,
        data_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.data_dir = data_dir
        self._http = session or requests.Session()
        self._custom_session = session is not None
        self._auth_verified = False
        self.cache = (
            cache
            if cache is not None
            else (ResponseCache(DEFAULT_CACHE_PATH) if settings.enable_cache else None)
        )
        self.usage_tracker = (
            usage_tracker
            if usage_tracker is not None
            else (
                None
                if self._custom_session
                else F0UsageTracker(DEFAULT_USAGE_PATH, monthly_limit=F0_MONTHLY_RECORD_LIMIT)
            )
        )

    def _post_analyze_chunk(
        self,
        kind: str,
        docs_chunk: list[tuple[str, str]],
        *,
        include_language: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Wysyla pojedyncza paczke dokumentow (do limitu zadania) do endpointu :analyze-text."""
        self.settings.validate()
        url = (
            f"{self.settings.endpoint.rstrip('/')}/language/:analyze-text"
            f"?api-version={self.settings.api_version}"
        )
        documents: list[dict[str, Any]] = []
        for doc_id, text in docs_chunk:
            entry: dict[str, Any] = {"id": doc_id, "text": text[:5120]}
            if include_language:
                entry["language"] = "pl"
            documents.append(entry)

        payload = {
            "kind": kind,
            "parameters": {"modelVersion": "latest"},
            "analysisInput": {"documents": documents},
        }
        headers = {
            "Ocp-Apim-Subscription-Key": self.settings.api_key,
            "Content-Type": "application/json",
        }

        def _single_attempt() -> dict[str, dict[str, Any]]:
            try:
                resp = self._http.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=self.settings.timeout_seconds,
                )
            except (requests.Timeout, requests.ConnectionError) as exc:
                raise _TransientAzureError(f"CONN: {exc}") from exc
            except requests.RequestException as exc:
                raise AzureServiceError(f"Błąd komunikacji HTTP z Azure AI Language: {exc}") from exc

            resp_headers = getattr(resp, "headers", None)
            retry_hint = parse_retry_after_seconds(resp_headers)

            if resp.status_code in {401, 403}:
                raise AzureAuthError(
                    "Błąd uwierzytelniania Azure AI Language (401/403). "
                    "Sprawdź poprawność AZURE_LANGUAGE_KEY oraz uprawnienia zasobu."
                )
            if resp.status_code == 404:
                raise AzureServiceError(
                    "Nie znaleziono endpointu Azure AI Language (404). Sprawdź AZURE_LANGUAGE_ENDPOINT."
                )
            if resp.status_code == 400:
                raise AzureServiceError(
                    f"Błędne zapytanie do Azure AI Language (400): {resp.text[:250]}"
                )
            if resp.status_code == 429:
                raise _TransientAzureError(
                    f"RATE_LIMIT: {resp.text[:200]}",
                    retry_after_seconds=retry_hint,
                )
            if resp.status_code in {500, 502, 503, 504}:
                raise _TransientAzureError(
                    f"SERVER_{resp.status_code}: {resp.text[:200]}",
                    retry_after_seconds=retry_hint,
                )
            if not resp.ok:
                raise AzureServiceError(
                    f"Nieoczekiwany błąd Azure AI Language (HTTP {resp.status_code})."
                )

            data = resp.json()
            results = data.get("results", {})
            docs = results.get("documents", [])
            errors = results.get("errors", [])
            if errors:
                err_id = errors[0].get("id", "?")
                err_msg = errors[0].get("error", {}).get("message", "Błąd dokumentu")
                raise AzureServiceError(f"Azure AI Language zwrócił błąd dokumentu (id={err_id}): {err_msg}")
            if not docs:
                raise AzureServiceError("Azure AI Language zwrócił pustą listę dokumentów.")

            self._auth_verified = True
            parsed_docs = {str(d.get("id", "")): d for d in docs}
            if self.usage_tracker is not None:
                chunk_records = sum(
                    count_azure_text_records(txt[:5120])
                    for doc_id, txt in docs_chunk
                    if doc_id in parsed_docs
                )
                self.usage_tracker.record_usage(
                    endpoint=self.settings.endpoint,
                    kind=kind,
                    text_records=chunk_records,
                    http_requests=1,
                )
            return parsed_docs

        try:
            return retry_with_backoff(
                _single_attempt,
                max_retries=self.settings.max_retries,
                base_delay_seconds=2.0,
                max_delay_seconds=30.0,
                retryable_exceptions=(_TransientAzureError,),
            )
        except _TransientAzureError as exc:
            if str(exc).startswith("RATE_LIMIT"):
                raise AzureRateLimitError(
                    "Przekroczono limit zapytań Azure AI Language (HTTP 429 / limit F0) mimo retry z backoffem."
                ) from exc
            raise AzureServiceError(
                "Usługa Azure AI Language jest chwilowo niedostępna lub przekroczono timeout."
            ) from exc

    def _analyze_text_batch_task(
        self,
        kind: str,
        docs_input: list[tuple[str, str]],
        *,
        include_language: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """Dzieli liste dokumentow zgodnie z limitem danego zadania (10 lub 5) i scala wyniki."""
        max_chunk = _TASK_MAX_BATCH_SIZE.get(kind, 5)
        merged: dict[str, dict[str, Any]] = {}
        for idx in range(0, len(docs_input), max_chunk):
            chunk = docs_input[idx : idx + max_chunk]
            merged.update(self._post_analyze_chunk(kind, chunk, include_language=include_language))
        return merged

    def _fetch_cloud_nlp_batch(self, docs_input: list[tuple[str, str]]) -> dict[str, dict[str, Any]]:
        """Pobiera sygnaly Azure AI Language dla paczki dokumentow (zrownoleglone po weryfikacji klucza)."""
        if not docs_input:
            return {}

        tasks = ["SentimentAnalysis", "KeyPhraseExtraction", "EntityRecognition"]
        if self.settings.enable_pii_check:
            tasks.append("PiiEntityRecognition")

        task_results: dict[str, dict[str, dict[str, Any]]] = {}

        # Dla pierwszego zapytania weryfikujemy klucz jednym wywolaniem (fail-fast 401/403 bez nadmiarowych zapytan)
        if not self._auth_verified:
            first_task = tasks[0]
            task_results[first_task] = self._analyze_text_batch_task(first_task, docs_input)
            remaining_tasks = tasks[1:]
        else:
            remaining_tasks = tasks

        if remaining_tasks:
            # Dla wstrzyknietych prostych mockow w testach lub 1 zadania unikamy narzutu watkow,
            # dla prawdziwej sesji HTTP wykonujemy zadania rownolegle (znacznie nizsza latencja RTT)
            if self._custom_session or len(remaining_tasks) == 1:
                for t_name in remaining_tasks:
                    task_results[t_name] = self._analyze_text_batch_task(t_name, docs_input)
            else:
                # Przy pojedynczym zgloszeniu do 4 zadan rownolegle; w batchu ostrozniej (2 watki) pod limit TPS F0
                workers = min(len(remaining_tasks), 4 if len(docs_input) == 1 else 2)
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = {
                        t_name: pool.submit(self._analyze_text_batch_task, t_name, docs_input)
                        for t_name in remaining_tasks
                    }
                    for t_name, fut in futures.items():
                        task_results[t_name] = fut.result()

        task_count = len(tasks)
        per_doc: dict[str, dict[str, Any]] = {}
        for doc_id, raw_doc_text in docs_input:
            s_doc = task_results.get("SentimentAnalysis", {}).get(doc_id, {})
            kp_doc = task_results.get("KeyPhraseExtraction", {}).get(doc_id, {})
            ner_doc = task_results.get("EntityRecognition", {}).get(doc_id, {})
            pii_doc = task_results.get("PiiEntityRecognition", {}).get(doc_id, {})
            per_doc[doc_id] = {
                "sentiment": s_doc.get("sentiment", "neutral"),
                "sentiment_scores": s_doc.get("confidenceScores", {}),
                "key_phrases": kp_doc.get("keyPhrases", []),
                "entities": ner_doc.get("entities", []),
                "pii_entities": pii_doc.get("entities", []),
                "azure_redacted_text": pii_doc.get("redactedText", ""),
                "text_records_used": task_count * count_azure_text_records(raw_doc_text[:5120]),
            }
        return per_doc

    def _fetch_cloud_nlp(self, text: str) -> dict[str, Any]:
        return self._fetch_cloud_nlp_batch([("1", text)])["1"]

    def _build_nlp_cache_key(self, full_text: str) -> str:
        return ResponseCache.build_nlp_key(
            full_text,
            region=self.settings.region,
            language="pl",
            enable_pii_check=self.settings.enable_pii_check,
        )

    def analyze_ticket(
        self,
        ticket: TicketInput,
        *,
        variant: str = "azure_language_sla_hybrid",
        use_cache: bool = True,
    ) -> TriageResult:
        """Klasyfikuje pojedyncze zgloszenie z wykorzystaniem Azure AI Language i cache warstwy cloud_nlp."""
        ticket.validate()
        if variant not in {"azure_language_standard", "azure_language_sla_hybrid"}:
            raise ValueError(f"Nieobsługiwany wariant Azure Language: {variant}")

        full_text = f"{ticket.title.strip()}. {ticket.description.strip()}"
        nlp_key = self._build_nlp_cache_key(full_text)

        started = time.perf_counter()
        cache_hit = False
        cloud_nlp: dict[str, Any] | None = None

        if use_cache and self.cache is not None:
            cached = self.cache.get(nlp_key)
            if cached is not None and "sentiment" in cached and "key_phrases" in cached:
                cloud_nlp = cached
                cache_hit = True

        if cloud_nlp is None:
            cloud_nlp = self._fetch_cloud_nlp(full_text)
            if use_cache and self.cache is not None:
                self.cache.set(nlp_key, cloud_nlp)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return self._build_variant_result(
            ticket,
            cloud_nlp,
            variant=variant,
            latency_ms=latency_ms,
            cache_hit=cache_hit,
            batch_size=1,
        )

    def analyze_tickets_batch(
        self,
        tickets: list[TicketInput],
        *,
        variant: str = "azure_language_sla_hybrid",
        use_cache: bool = True,
        macro_batch_size: int = 10,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> list[TriageResult]:
        """Przetwarza wsadowo liste zgloszen w paczkach dokumentow REST API Azure AI Language.

        Redukuje liczbe polaczen HTTP ~7-krotnie wzgledem odpytywania pojedynczego (10 dok./zapytanie
        dla Sentiment i KeyPhrases, 5 dok./zapytanie dla NER i PII) i odpytuje chmure wylacznie
        dla rekordow nieobecnych w lokalnym cache `cloud_nlp`.
        """
        if variant not in {"azure_language_standard", "azure_language_sla_hybrid"}:
            raise ValueError(f"Nieobsługiwany wariant Azure Language: {variant}")
        if not tickets:
            return []

        for t in tickets:
            t.validate()

        total = len(tickets)
        resolved_nlp: dict[int, tuple[dict[str, Any], bool, float, int]] = {}
        uncached_indices: list[tuple[int, str, str]] = []

        for idx, t in enumerate(tickets):
            full_text = f"{t.title.strip()}. {t.description.strip()}"
            nlp_key = self._build_nlp_cache_key(full_text)
            if use_cache and self.cache is not None:
                cached = self.cache.get(nlp_key)
                if cached is not None and "sentiment" in cached and "key_phrases" in cached:
                    resolved_nlp[idx] = (cached, True, 0.1, 1)
                    continue
            uncached_indices.append((idx, full_text, nlp_key))

        done_count = len(resolved_nlp)
        if progress_callback and done_count > 0:
            progress_callback(done_count, total)

        step = max(1, min(macro_batch_size, 10))
        for start_pos in range(0, len(uncached_indices), step):
            macro_slice = uncached_indices[start_pos : start_pos + step]
            docs_payload = [(str(orig_idx), full_text) for orig_idx, full_text, _key in macro_slice]

            t0 = time.perf_counter()
            batch_nlp = self._fetch_cloud_nlp_batch(docs_payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            per_item_ms = round(elapsed_ms / len(macro_slice), 2)

            to_cache: dict[str, dict[str, Any]] = {}
            for orig_idx, _full_text, nlp_key in macro_slice:
                doc_nlp = batch_nlp[str(orig_idx)]
                resolved_nlp[orig_idx] = (doc_nlp, False, per_item_ms, len(macro_slice))
                to_cache[nlp_key] = doc_nlp

            if use_cache and self.cache is not None and to_cache:
                self.cache.set_many(to_cache)

            done_count += len(macro_slice)
            if progress_callback:
                progress_callback(done_count, total)

        results: list[TriageResult] = []
        for idx, ticket in enumerate(tickets):
            cloud_nlp, is_hit, lat_ms, b_size = resolved_nlp[idx]
            results.append(
                self._build_variant_result(
                    ticket,
                    cloud_nlp,
                    variant=variant,
                    latency_ms=lat_ms,
                    cache_hit=is_hit,
                    batch_size=b_size,
                )
            )
        return annotate_queue_duplicates(results)

    def _build_variant_result(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        *,
        variant: str,
        latency_ms: float,
        cache_hit: bool,
        batch_size: int,
    ) -> TriageResult:
        if variant == "azure_language_standard":
            return self._build_standard_result(
                ticket,
                cloud_nlp,
                latency_ms=latency_ms,
                cache_hit=cache_hit,
                batch_size=batch_size,
            )
        return self._build_hybrid_sla_result(
            ticket,
            cloud_nlp,
            latency_ms=latency_ms,
            cache_hit=cache_hit,
            batch_size=batch_size,
        )

    def _extract_entities_from_cloud(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        *,
        hybrid: bool,
    ) -> ExtractedEntities:
        raw_text = f"{ticket.title} {ticket.description}"
        clean_title = _NEGATION_CLAUSE_RE.sub("", ticket.title) if hybrid else ticket.title
        clean_desc = _NEGATION_CLAUSE_RE.sub("", ticket.description) if hybrid else ticket.description
        cleaned_text = f"{clean_title} {clean_desc}"
        lowered = cleaned_text.lower()

        azure_ents: list[dict[str, Any]] = cloud_nlp.get("entities", [])
        azure_phrases: list[str] = cloud_nlp.get("key_phrases", [])

        # 1. Urzadzenie sprzetowe (tytul najpierw, potem opis, nastepnie Azure NER Product)
        device = ""
        for source_segment in (clean_title, clean_desc):
            for pat, canonical in _DEVICE_PATTERNS:
                m = re.search(pat, source_segment, flags=re.IGNORECASE)
                if m:
                    device = m.expand(canonical) if (canonical and "\\" in canonical) else (canonical or m.group(0).strip())
                    break
            if device:
                break

        if not device:
            for ent in azure_ents:
                if ent.get("category") == "Product":
                    txt = str(ent.get("text", "")).strip()
                    if len(txt) > 3 and any(
                        hw in txt.lower()
                        for hw in ("laptop", "drukark", "mysz", "monitor", "stacj", "zasilacz", "ipad", "słuchaw", "telefon", "terminal", "skaner", "niszczark")
                    ):
                        device = txt
                        break

        # 2. System / usluga IT (konkretny system w tytule -> opisie -> protokol -> wlasna nazwa Azure NER bez sprzetu)
        system_name = (
            _find_earliest_system(clean_title, _SPECIFIC_SYSTEMS)
            or _find_earliest_system(clean_desc, _SPECIFIC_SYSTEMS)
            or _find_earliest_system(clean_title, _PROTOCOL_SYSTEMS)
            or _find_earliest_system(clean_desc, _PROTOCOL_SYSTEMS)
        )
        if not system_name and "konta ad" in clean_title.lower():
            system_name = "Active Directory"

        if not system_name:
            dev_low = device.lower()
            for ent in azure_ents:
                if ent.get("category") in {"Product", "Organization"}:
                    cand = str(ent.get("text", "")).strip()
                    # Akceptuj tylko nazwy wlasne (wielka litera) niebedace sprzetem ani wyodrebnionym urzadzeniem
                    if (
                        len(cand) > 2
                        and cand[0].isupper()
                        and not any(hw in cand.lower() for hw in _HARDWARE_BRAND_WORDS)
                        and (not dev_low or (cand.lower() not in dev_low and dev_low not in cand.lower()))
                    ):
                        system_name = cand
                        break

        # 3. Kod bledu (bez falszywych trafien z identyfikatorow technicznych typu USR-204)
        error_code = ""
        err_match = _ERROR_CODE_REGEX.search(raw_text)
        if err_match:
            raw_code = err_match.group(0).strip()
            raw_code = re.sub(r"^HTTP\s*", "", raw_code, flags=re.IGNORECASE)
            raw_code = re.sub(r"^NET::", "", raw_code, flags=re.IGNORECASE)
            error_code = raw_code
        else:
            for ent in azure_ents:
                if ent.get("category") == "Quantity" and ent.get("subcategory") == "Number":
                    val = str(ent.get("text", "")).strip()
                    if val in {"403", "404", "500", "502", "503", "504", "-455"}:
                        error_code = val
                        break

        # 4. Zakres oddzialywania (rozroznienie pojedynczego oddzialu/dzialu od calej firmy)
        scope_source = f"{lowered} {' '.join(p.lower() for p in azure_phrases)}"
        scope = _detect_affected_scope(scope_source)

        return ExtractedEntities(
            system_name=system_name,
            error_code=error_code,
            device=device,
            affected_scope=scope,
        )

    def _build_standard_result(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        *,
        latency_ms: float,
        cache_hit: bool,
        batch_size: int,
    ) -> TriageResult:
        """Prostszy wariant oparty bezposrednio na frazach kluczowych i sentymencie Azure."""
        full_text = f"{ticket.title.strip()}. {ticket.description.strip()}"
        entities = self._extract_entities_from_cloud(ticket, cloud_nlp, hybrid=False)
        key_phrases_text = " ".join(cloud_nlp.get("key_phrases", [])).lower()
        combined = f"{ticket.title.lower()} {key_phrases_text}"

        scores: dict[str, int] = {}
        for cat, weighted_terms in _CATEGORY_WEIGHTS.items():
            scores[cat] = sum(w for term, w in weighted_terms if term in combined)

        best_cat = max(scores, key=lambda c: scores[c])
        if scores[best_cat] == 0:
            best_cat = "Oprogramowanie"

        sentiment = str(cloud_nlp.get("sentiment", "neutral"))
        neg_score = float((cloud_nlp.get("sentiment_scores") or {}).get("negative", 0.0))

        if entities.affected_scope == "cala_firma" or best_cat == "Awaria krytyczna":
            priority = "Krytyczny"
        elif sentiment == "negative" and neg_score >= 0.70:
            priority = "Wysoki"
        elif sentiment in {"negative", "mixed"}:
            priority = "Średni"
        else:
            priority = "Niski"

        key_phrases = cloud_nlp.get("key_phrases", [])
        pii_res = filter_and_redact_pii(full_text, cloud_nlp.get("pii_entities"))
        safe_phrases = (
            [scrub_text_with_known_pii(kp, pii_res.accepted_entities) for kp in key_phrases]
            if pii_res.detected
            else key_phrases
        )
        conf_score, needs_review = _compute_cloud_confidence(
            scores,
            entities=entities,
            key_phrases=safe_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            known_match=False,
            saturation_points=10.0,
        )
        review_note = " Niska pewność — zalecana weryfikacja operatora L1." if needs_review else ""
        records_used = 0 if cache_hit else int(cloud_nlp.get("text_records_used", 3))

        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="azure_language_standard",
            category=best_cat,
            priority=priority,
            ticket_type="Incydent",
            confidence_score=conf_score,
            needs_human_review=needs_review,
            entities=entities,
            summary=(
                f"[Azure Language Standard] Sentyment: {sentiment} "
                f"(neg={neg_score:.2f}). Frazy: {', '.join(safe_phrases[:4]) or 'brak'}."
            ),
            suggested_action=f"Przekazać zgłoszenie z kategorii {best_cat} do kolejki priorytetu {priority}.",
            draft_reply="Dziękujemy za zgłoszenie. Zostało ono zarejestrowane w systemie Helpdesk IT.",
            confidence_note=f"Klasyfikacja oparta bezpośrednio na frazach kluczowych i sentymencie Azure AI Language.{review_note}",
            azure_sentiment=sentiment,
            azure_sentiment_scores=cloud_nlp.get("sentiment_scores", {}),
            azure_key_phrases=safe_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            pii_detected=pii_res.detected,
            pii_categories=pii_res.categories,
            redacted_text=pii_res.redacted_text,
            known_incident_match=False,
            sla_target_hours=None,
            escalation_team="L1 Helpdesk",
            tool_calls=[
                ToolCallRecord(
                    tool_name="azure_ai_language_analyze",
                    arguments={
                        "tasks": ["Sentiment", "KeyPhrases", "NER", "PII"],
                        "language": "pl",
                        "batch_size": batch_size,
                    },
                    result={"sentiment": sentiment, "key_phrases": safe_phrases[:5], "cache_hit": cache_hit},
                )
            ],
            latency_ms=latency_ms,
            text_records_used=records_used,
            batch_size=batch_size,
            estimated_cost_usd=0.0,
            cache_hit=cache_hit,
            model_name=f"azure-ai-language ({self.settings.region})",
        )

    def _build_hybrid_sla_result(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        *,
        latency_ms: float,
        cache_hit: bool,
        batch_size: int,
    ) -> TriageResult:
        """Zaawansowany wariant hybrydowy: Azure AI Language + negacje pl-PL + ITIL 2D (Incydent/Wniosek) + PII Redaction."""
        full_text = f"{ticket.title.strip()}. {ticket.description.strip()}"
        entities = self._extract_entities_from_cloud(ticket, cloud_nlp, hybrid=True)
        raw_text = f"{ticket.title} {ticket.description}"
        title_clean_low = _NEGATION_CLAUSE_RE.sub("", ticket.title).lower()
        text_no_neg = _NEGATION_CLAUSE_RE.sub("", raw_text).lower()
        key_phrases: list[str] = cloud_nlp.get("key_phrases", [])
        phrases_lower = " ".join(p.lower() for p in key_phrases)

        ticket_type = _detect_ticket_type(title_clean_low, text_no_neg)

        # Wazenie: oczyszczony tytul (x2), frazy Azure (x2), tresc bez zaprzeczen (x1)
        scores: dict[str, int] = {}
        for cat, weighted_terms in _CATEGORY_WEIGHTS.items():
            s = 0
            for term, w in weighted_terms:
                if term in title_clean_low:
                    s += w * 2
                if term in phrases_lower:
                    s += w * 2
                if term in text_no_neg:
                    s += w
            scores[cat] = s

        # Eskalacja do Awarii krytycznej: cala firma, zagrozenie bezpieczenstwa sieciowego lub postój systemu biznesowego w dziale/na liniach
        is_dept_business_outage = entities.affected_scope == "dzial_lub_zespol" and any(
            k in text_no_neg
            for k in (
                "503",
                "500",
                "nie może otworzyć",
                "praca działu stoi",
                "magazyn stoi",
                "żaden konsultant",
                "żaden z ",
                "żadna z ",
            )
        )
        if entities.affected_scope == "cala_firma" or ticket_type == "Bezpieczeństwo" or is_dept_business_outage:
            scores["Awaria krytyczna"] += 15

        best_cat = max(scores, key=lambda c: scores[c])
        if scores[best_cat] == 0:
            best_cat = "Oprogramowanie"

        # Polityka SLA w modelu 2D (typ zgloszenia x kategoria x skala) oraz precyzyjna weryfikacja znanych incydentow
        sla_info = lookup_sla_policy(
            best_cat,
            entities.affected_scope,
            data_dir=self.data_dir,
            ticket_type=ticket_type,
        )
        inc_lookup_name = entities.system_name or (f"Błąd {entities.error_code}" if entities.error_code else "")
        inc_info = check_known_incidents(
            inc_lookup_name,
            data_dir=self.data_dir,
            context_text=text_no_neg,
            ticket_type=ticket_type,
        )
        known_match = bool(inc_info.get("matched", False))

        sentiment = str(cloud_nlp.get("sentiment", "neutral"))
        neg_score = float((cloud_nlp.get("sentiment_scores") or {}).get("negative", 0.0))

        # Kalibracja priorytetu ITIL Impact x Urgency
        priority = str(sla_info.get("recommended_priority", "Średni"))
        if best_cat == "Awaria krytyczna" or entities.affected_scope == "cala_firma" or ticket_type == "Bezpieczeństwo":
            priority = "Krytyczny"
        elif ticket_type == "Wniosek usługowy":
            priority = "Niski"
        elif any(k in text_no_neg for k in _EXPLICIT_DEFERRAL_CUES):
            priority = "Niski"
        elif any(
            k in text_no_neg
            for k in (
                "pęknięty ekran",
                "matryca jest pęknięta",
                "połowa ekranu jest czarna",
                "zalaniu",
                "nie włącza się",
                "nie reaguje",
                "0x80070005",
                "pkcs11",
                "wsaetimedout",
                "err_connection_timed_out",
                "err_network_changed",
                "brak internetu",
            )
        ):
            if priority in {"Niski", "Średni"}:
                priority = "Wysoki"
        elif (
            entities.affected_scope == "pojedynczy_uzytkownik"
            and any(k in text_no_neg for k in ("wolne działanie", "spadł do "))
            and not any(k in text_no_neg for k in ("brak ", "błąd", "504", "503", "500", "timeout"))
        ):
            # Pojedyncze stanowisko z lekkim spadkiem przepustowosci bez utraty polaczenia
            priority = "Niski"
        elif best_cat == "Sprzęt" and entities.affected_scope == "pojedynczy_uzytkownik":
            if any(k in text_no_neg for k in ("myszce", "myszka", "scroll", "baterii")):
                priority = "Niski"
            elif priority == "Niski":
                priority = "Średni"

        if known_match and priority == "Niski":
            priority = "Średni"
        if (
            known_match
            and best_cat in {"Sieć i VPN", "Oprogramowanie"}
            and priority == "Średni"
            and entities.affected_scope != "pojedynczy_uzytkownik"
        ):
            priority = "Wysoki"

        sla_hours = int(sla_info.get("sla_target_hours", 8))
        esc_team = str(sla_info.get("escalation_team", "L1 Helpdesk"))
        workaround = ""
        if known_match and inc_info.get("incidents"):
            inc_first = inc_info["incidents"][0]
            workaround = f" Znany incydent {inc_first['incident_id']}: {inc_first['workaround']}"

        pii_res = filter_and_redact_pii(full_text, cloud_nlp.get("pii_entities"))
        safe_phrases = (
            [scrub_text_with_known_pii(kp, pii_res.accepted_entities) for kp in key_phrases]
            if pii_res.detected
            else key_phrases
        )
        pii_note = (
            f" Zamaskowano dane PII ({', '.join(pii_res.categories)})."
            if pii_res.detected
            else ""
        )

        action = (
            f"[{ticket_type}] Przypisać do zespołu {esc_team} "
            f"(SLA {sla_hours} h, priorytet {priority}).{workaround}"
        )
        tone_prefix = (
            "Przepraszamy za utrudnienia i rozumiemy pilność sytuacji. "
            if ticket_type != "Wniosek usługowy" and sentiment == "negative" and neg_score >= 0.6
            else ""
        )
        type_label = "wniosek usługowy" if ticket_type == "Wniosek usługowy" else "zgłoszenie"
        draft_reply = (
            f"Dzień dobry, {tone_prefix}{type_label} zakwalifikowano do kategorii '{best_cat}' "
            f"(typ: {ticket_type}, priorytet {priority}, docelowy czas SLA: {sla_hours} h) i przekazano do {esc_team}."
            f"{' Tymczasowe obejście: ' + inc_info['incidents'][0]['workaround'] if known_match and inc_info.get('incidents') else ''}"
        )

        tool_calls = [
            ToolCallRecord(
                tool_name="azure_ai_language_analyze",
                arguments={
                    "tasks": ["Sentiment", "KeyPhrases", "NER", "PII"],
                    "language": "pl",
                    "batch_size": batch_size,
                },
                result={
                    "sentiment": sentiment,
                    "negative_score": neg_score,
                    "key_phrases": safe_phrases[:6],
                    "pii_detected": pii_res.detected,
                    "pii_categories": pii_res.categories,
                    "cache_hit": cache_hit,
                },
            ),
            ToolCallRecord(
                tool_name="check_known_incidents",
                arguments={"system_name": inc_lookup_name, "ticket_type": ticket_type},
                result=inc_info,
            ),
            ToolCallRecord(
                tool_name="lookup_sla_policy",
                arguments={
                    "ticket_type": ticket_type,
                    "category": best_cat,
                    "affected_scope": entities.affected_scope,
                },
                result=sla_info,
            ),
        ]

        conf_score, needs_review = _compute_cloud_confidence(
            scores,
            entities=entities,
            key_phrases=safe_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            known_match=known_match,
            saturation_points=22.0,
        )
        review_note = " Niska pewność — zalecana weryfikacja operatora L1." if needs_review else ""
        records_used = 0 if cache_hit else int(cloud_nlp.get("text_records_used", 3))

        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="azure_language_sla_hybrid",
            category=best_cat,
            priority=priority,
            ticket_type=ticket_type,
            confidence_score=conf_score,
            needs_human_review=needs_review,
            entities=entities,
            summary=(
                f"Typ: {ticket_type} | Kategoria: {best_cat} | Sentyment Azure: {sentiment} ({neg_score:.2f}) | "
                f"Frazy: {', '.join(safe_phrases[:4]) or 'brak'}."
            ),
            suggested_action=action,
            draft_reply=draft_reply,
            confidence_note=(
                f"Hybryda Azure AI Language + ITIL 2D (Incydent/Wniosek) + negacje pl-PL.{pii_note}{review_note}"
            ),
            azure_sentiment=sentiment,
            azure_sentiment_scores=cloud_nlp.get("sentiment_scores", {}),
            azure_key_phrases=safe_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            pii_detected=pii_res.detected,
            pii_categories=pii_res.categories,
            redacted_text=pii_res.redacted_text,
            known_incident_match=known_match,
            sla_target_hours=sla_hours,
            escalation_team=esc_team,
            tool_calls=tool_calls,
            latency_ms=latency_ms,
            text_records_used=records_used,
            batch_size=batch_size,
            estimated_cost_usd=0.0,
            cache_hit=cache_hit,
            model_name=f"azure-ai-language ({self.settings.region})",
        )
