"""Klient Azure AI Language (REST API) z obsluga retry, cache, bledow i logika triage pl-PL."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import requests

from src.config import AzureLanguageSettings, DEFAULT_CACHE_PATH
from src.models import (
    AzureAuthError,
    AzureRateLimitError,
    AzureServiceError,
    ExtractedEntities,
    TicketInput,
    ToolCallRecord,
    TriageResult,
)
from src.retry_cache import ResponseCache, retry_with_backoff
from src.tools import check_known_incidents, lookup_sla_policy


class _TransientAzureError(Exception):
    """Wewnetrzny wyjatek dla bledow kwalifikujacych sie do retry z backoffem."""


_NEGATION_CLAUSE_RE = re.compile(
    r"(?:nie\s+chodzi\s+o|nie\s+jest\s+to\s+problem\s+z)\s+[^,\.;]+(?:,\s*|\s+)(?:tylko|lecz|ale)\s*",
    flags=re.IGNORECASE,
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
        ("wszyscy pracownicy", 5),
        ("wszyscy użytkownicy", 5),
        ("nikt w firmie", 5),
        ("nikt nie może", 4),
        ("wszystkie 15 osób", 5),
        ("wszystkie stanowiska", 4),
        ("masowe wylogowania", 5),
        ("masowy problem", 5),
        ("ransomware", 6),
        ("phishing", 6),
        ("phishingu", 6),
        ("szyfrowania plików", 6),
        (".locked", 6),
        ("izolacja sieci", 5),
        ("żądaniem okupu", 6),
        ("kilka działów", 5),
        ("padł serwer", 5),
        ("przestały odpowiadać", 4),
        ("całkowity brak", 4),
        ("praca działu stoi", 5),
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
        ("ethernet", 4),
        ("tunel", 4),
        ("ipsec", 4),
        ("dns", 3),
        ("bramką", 3),
        ("bramki", 3),
        ("internetu", 3),
        ("internet", 3),
        ("err_connection_timed_out", 4),
        ("err_network_changed", 4),
    ),
    "Dostępy i konta": (
        ("hasło", 3),
        ("hasła", 3),
        ("mfa", 4),
        ("authenticator", 4),
        ("uprawnień", 4),
        ("uprawnienia", 4),
        ("dostępu", 3),
        ("dostęp", 3),
        ("odblokowanie konta", 5),
        ("zablokowane", 4),
        ("nowego konta", 5),
        ("utworzenie konta", 5),
        ("założenie konta", 5),
        ("zmiana nazwiska", 4),
        ("aliasu", 3),
        ("active directory", 4),
        ("sso", 4),
        ("403 forbidden", 4),
        ("403", 3),
        ("odmowa dostępu", 4),
        ("aadsts50053", 5),
        ("grupy uprawnień", 4),
    ),
    "Sprzęt": (
        ("laptop", 3),
        ("laptopie", 3),
        ("laptopa", 3),
        ("myszka", 4),
        ("myszce", 4),
        ("scroll", 4),
        ("drukarka", 4),
        ("podajnika papieru", 4),
        ("monitor", 3),
        ("monitorach", 3),
        ("stacja dokująca", 4),
        ("stacji dokującej", 4),
        ("klawiatura", 4),
        ("klawisze", 3),
        ("matryca", 4),
        ("pęknięty ekran", 5),
        ("zasilacz", 4),
        ("bateria", 3),
        ("terminal", 3),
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
        ("comarch", 2),
        ("jira", 2),
        ("aktualizacji", 3),
        ("aktualizację", 3),
        ("instalacji", 3),
        ("instalacja", 3),
        ("aplikacja", 2),
        ("program", 2),
        ("licencji", 3),
        ("0x80070005", 4),
        ("0xc0000005", 4),
        ("pkcs11", 4),
        ("wsaetimedout", 3),
    ),
}

_KNOWN_SYSTEMS: tuple[str, ...] = (
    "Comarch ERP Optima",
    "Comarch ERP",
    "Cisco AnyConnect",
    "Microsoft Teams",
    "Microsoft 365",
    "Active Directory",
    "FortiClient",
    "SAP GUI",
    "SharePoint",
    "Outlook",
    "Exchange",
    "Excel",
    "Jira",
    "Zendesk",
    "Płatnik",
    "Szafir",
    "CRM",
    "Wi-Fi",
    "Ethernet",
    "DNS",
    "SSO",
    "VPN",
)

_DEVICE_REGEXES: tuple[str, ...] = (
    r"laptop(?:ie|a)?\s+Dell\s+Latitude\s+\d+",
    r"laptop(?:ie|a)?\s+Lenovo\s+ThinkPad\s+[A-Za-z0-9]+",
    r"stacj[aęi]\s+dokując[aąej]+\s+Dell\s+WD19",
    r"drukark[aąie]\s+HP\s+LaserJet\s*[A-Za-z0-9]*",
    r"zasilacz(?:a)?\s+(?:\d+W\s+do\s+)?HP\s+EliteBook",
    r"mysz(?:ka|ce)\s+Logitech",
    r"słuchaw(?:ek|kach|ki)\s+Jabra",
    r"telefon\s+służbowy",
    r"terminal\s+kasowy",
    r"iPad\s+Pro",
    r"HP\s+EliteBook",
    r"Dell\s+Latitude\s+\d+",
    r"Lenovo\s+ThinkPad\s+[A-Za-z0-9]+",
)

_ERROR_CODE_REGEX = re.compile(
    r"\b(?:ERR_[A-Z0-9_]+|PKCS11_ERR_[A-Z0-9_]+|AADSTS\d+|WSAETIMEDOUT|0x[0-9A-Fa-f]{6,8}|HTTP\s*\d{3}|[45]\d{2}|-\d{3})\b"
)


class AzureLanguageTriageClient:
    """Klient Azure AI Language wykonujacy analize sentymentu, fraz kluczowych, NER i PII."""

    def __init__(
        self,
        settings: AzureLanguageSettings,
        *,
        session: requests.Session | None = None,
        cache: ResponseCache | None = None,
        data_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.data_dir = data_dir
        self._http = session or requests.Session()
        self.cache = (
            cache
            if cache is not None
            else (ResponseCache(DEFAULT_CACHE_PATH) if settings.enable_cache else None)
        )

    def _analyze_text_task(self, kind: str, text: str, include_language: bool = True) -> dict[str, Any]:
        self.settings.validate()
        url = (
            f"{self.settings.endpoint.rstrip('/')}/language/:analyze-text"
            f"?api-version={self.settings.api_version}"
        )
        doc: dict[str, Any] = {"id": "1", "text": text}
        if include_language:
            doc["language"] = "pl"

        payload = {
            "kind": kind,
            "parameters": {"modelVersion": "latest"},
            "analysisInput": {"documents": [doc]},
        }
        headers = {
            "Ocp-Apim-Subscription-Key": self.settings.api_key,
            "Content-Type": "application/json",
        }

        def _single_attempt() -> dict[str, Any]:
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
                raise _TransientAzureError(f"RATE_LIMIT: {resp.text[:200]}")
            if resp.status_code in {500, 502, 503, 504}:
                raise _TransientAzureError(f"SERVER_{resp.status_code}: {resp.text[:200]}")
            if not resp.ok:
                raise AzureServiceError(
                    f"Nieoczekiwany błąd Azure AI Language (HTTP {resp.status_code})."
                )

            data = resp.json()
            results = data.get("results", {})
            docs = results.get("documents", [])
            errors = results.get("errors", [])
            if errors:
                err_msg = errors[0].get("error", {}).get("message", "Błąd dokumentu")
                raise AzureServiceError(f"Azure AI Language zwrócił błąd dokumentu: {err_msg}")
            if not docs:
                raise AzureServiceError("Azure AI Language zwrócił pustą listę dokumentów.")
            return docs[0]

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

    def _fetch_cloud_nlp(self, text: str) -> dict[str, Any]:
        """Pobiera wyniki SentimentAnalysis, KeyPhraseExtraction, EntityRecognition oraz opcjonalnie PII."""
        sentiment_doc = self._analyze_text_task("SentimentAnalysis", text, include_language=True)
        phrases_doc = self._analyze_text_task("KeyPhraseExtraction", text, include_language=True)
        ner_doc = self._analyze_text_task("EntityRecognition", text, include_language=True)
        records_used = 3

        pii_entities: list[dict[str, Any]] = []
        if self.settings.enable_pii_check:
            pii_doc = self._analyze_text_task("PiiEntityRecognition", text, include_language=True)
            pii_entities = pii_doc.get("entities", [])
            records_used += 1

        return {
            "sentiment": sentiment_doc.get("sentiment", "neutral"),
            "sentiment_scores": sentiment_doc.get("confidenceScores", {}),
            "key_phrases": phrases_doc.get("keyPhrases", []),
            "entities": ner_doc.get("entities", []),
            "pii_entities": pii_entities,
            "text_records_used": records_used,
        }

    def analyze_ticket(
        self,
        ticket: TicketInput,
        *,
        variant: str = "azure_language_sla_hybrid",
        use_cache: bool = True,
    ) -> TriageResult:
        """Klasyfikuje zgloszenie z wykorzystaniem Azure AI Language i logiki biznesowej."""
        ticket.validate()
        if variant not in {"azure_language_standard", "azure_language_sla_hybrid"}:
            raise ValueError(f"Nieobsługiwany wariant Azure Language: {variant}")

        cache_key = ""
        if use_cache and self.cache is not None:
            cache_key = ResponseCache.build_key(
                variant=variant,
                model_name=f"azure-ai-language-{self.settings.region}",
                title=ticket.title,
                description=ticket.description,
                department=ticket.department,
            )
            cached = self.cache.get(cache_key)
            if cached is not None:
                return self._result_from_dict(cached, ticket=ticket, cache_hit=True)

        full_text = f"{ticket.title.strip()}. {ticket.description.strip()}"
        started = time.perf_counter()
        cloud_nlp = self._fetch_cloud_nlp(full_text)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if variant == "azure_language_standard":
            result = self._build_standard_result(ticket, cloud_nlp, latency_ms)
        else:
            result = self._build_hybrid_sla_result(ticket, cloud_nlp, latency_ms)

        if use_cache and self.cache is not None and cache_key:
            self.cache.set(cache_key, result.to_dict())

        return result

    def _extract_entities_from_cloud(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        *,
        hybrid: bool,
    ) -> ExtractedEntities:
        raw_text = f"{ticket.title} {ticket.description}"
        cleaned_text = _NEGATION_CLAUSE_RE.sub("", raw_text) if hybrid else raw_text
        lowered = cleaned_text.lower()

        azure_ents: list[dict[str, Any]] = cloud_nlp.get("entities", [])
        azure_phrases: list[str] = cloud_nlp.get("key_phrases", [])

        # 1. System / usluga (priorytet: dopasowanie do katalogu + encje Product z Azure NER + frazy)
        system_name = ""
        for candidate in _KNOWN_SYSTEMS:
            if candidate.lower() in lowered:
                system_name = candidate
                break
        if not system_name:
            hardware_words = ("gniazdo", "komputer", "laptop", "drukark", "mysz", "monitor", "stacj", "zasilacz", "kabel", "bateri", "skaner", "klawiatur", "ipad", "tablet")
            for ent in azure_ents:
                if ent.get("category") in {"Product", "Organization"}:
                    cand = str(ent.get("text", "")).strip()
                    if len(cand) > 2 and not any(hw in cand.lower() for hw in hardware_words):
                        system_name = cand
                        break

        # 2. Kod bledu (Azure NER Quantity/Number + wzorce kodow bledow)
        error_code = ""
        err_match = _ERROR_CODE_REGEX.search(raw_text)
        if err_match:
            error_code = err_match.group(0).replace("HTTP ", "").strip()
        else:
            for ent in azure_ents:
                if ent.get("category") == "Quantity" and ent.get("subcategory") == "Number":
                    val = str(ent.get("text", "")).strip()
                    if val in {"403", "404", "500", "502", "503", "504", "-455"}:
                        error_code = val
                        break

        # 3. Urzadzenie (Azure Product NER + doprecyzowanie wzorcem)
        device = ""
        for pat in _DEVICE_REGEXES:
            m = re.search(pat, raw_text, flags=re.IGNORECASE)
            if m:
                device = m.group(0).strip()
                break
        if not device:
            for ent in azure_ents:
                if ent.get("category") == "Product":
                    txt = str(ent.get("text", "")).strip()
                    if len(txt) > 3 and txt.lower() not in {"a", "o", "w"}:
                        if any(hw in txt.lower() for hw in ("laptop", "drukark", "mysz", "monitor", "stacj", "zasilacz", "ipad", "słuchaw", "telefon", "terminal")):
                            device = txt
                            break

        # 4. Zakres oddzialywania
        scope_source = f"{lowered} {' '.join(p.lower() for p in azure_phrases)}"
        scope = "pojedynczy_uzytkownik"
        if any(
            k in scope_source
            for k in (
                "cała firma",
                "w całej firmie",
                "dla całej firmy",
                "wszyscy pracownicy",
                "wszyscy użytkownicy",
                "nikt w firmie",
                "wszystkich działach",
                "kilka działów",
            )
        ):
            scope = "cala_firma"
        elif any(
            k in scope_source
            for k in (
                "cały dział",
                "w całym dziale",
                "cały zespół",
                "w całym zespole",
                "cała hala",
                "na całej hali",
                "wszystkie 15 osób",
                "wszystkich osób",
                "całego działu",
                "całego zespołu",
                "trzech komputerach",
            )
        ):
            scope = "dzial_lub_zespol"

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
        latency_ms: float,
    ) -> TriageResult:
        """Prostszy wariant oparty bezposrednio na frazach kluczowych i sentymencie Azure."""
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
        pii_found = bool(cloud_nlp.get("pii_entities"))
        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="azure_language_standard",
            category=best_cat,
            priority=priority,
            entities=entities,
            summary=(
                f"[Azure Language Standard] Sentyment: {sentiment} "
                f"(neg={neg_score:.2f}). Frazy: {', '.join(key_phrases[:4]) or 'brak'}."
            ),
            suggested_action=f"Przekazać zgłoszenie z kategorii {best_cat} do kolejki priorytetu {priority}.",
            draft_reply="Dziękujemy za zgłoszenie. Zostało ono zarejestrowane w systemie Helpdesk IT.",
            confidence_note="Klasyfikacja oparta bezpośrednio na frazach kluczowych i sentymencie Azure AI Language.",
            azure_sentiment=sentiment,
            azure_sentiment_scores=cloud_nlp.get("sentiment_scores", {}),
            azure_key_phrases=key_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            pii_detected=pii_found,
            known_incident_match=False,
            sla_target_hours=None,
            escalation_team="L1 Helpdesk",
            tool_calls=[
                ToolCallRecord(
                    tool_name="azure_ai_language_analyze",
                    arguments={"tasks": ["Sentiment", "KeyPhrases", "NER"], "language": "pl"},
                    result={"sentiment": sentiment, "key_phrases": key_phrases[:5]},
                )
            ],
            latency_ms=latency_ms,
            text_records_used=int(cloud_nlp.get("text_records_used", 3)),
            estimated_cost_usd=0.0,
            cache_hit=False,
            model_name=f"azure-ai-language ({self.settings.region})",
        )

    def _build_hybrid_sla_result(
        self,
        ticket: TicketInput,
        cloud_nlp: dict[str, Any],
        latency_ms: float,
    ) -> TriageResult:
        """Zaawansowany wariant hybrydowy: Azure AI Language + negacje pl-PL + SLA + incydenty."""
        entities = self._extract_entities_from_cloud(ticket, cloud_nlp, hybrid=True)
        raw_text = f"{ticket.title} {ticket.description}"
        text_no_neg = _NEGATION_CLAUSE_RE.sub("", raw_text).lower()
        key_phrases: list[str] = cloud_nlp.get("key_phrases", [])
        phrases_lower = " ".join(p.lower() for p in key_phrases)

        # Wazenie: tytul (x2), frazy Azure (x2), tresc bez zaprzeczen (x1)
        scores: dict[str, int] = {}
        for cat, weighted_terms in _CATEGORY_WEIGHTS.items():
            s = 0
            title_low = ticket.title.lower()
            for term, w in weighted_terms:
                if term in title_low:
                    s += w * 2
                if term in phrases_lower:
                    s += w * 2
                if term in text_no_neg:
                    s += w
            scores[cat] = s

        # Jesli zakres to cala firma lub wiele dzialow i awaria uslugi, premiuj Awarie krytyczna
        if entities.affected_scope == "cala_firma" or (
            entities.affected_scope == "dzial_lub_zespol"
            and any(k in text_no_neg for k in ("503", "500", "nie może otworzyć", "praca działu stoi", "żaden"))
        ):
            scores["Awaria krytyczna"] += 12

        best_cat = max(scores, key=lambda c: scores[c])
        if scores[best_cat] == 0:
            best_cat = "Oprogramowanie"

        # Wywołanie reguł SLA i bazy znanych incydentów
        sla_info = lookup_sla_policy(best_cat, entities.affected_scope, data_dir=self.data_dir)
        inc_query = entities.system_name or " ".join(key_phrases[:3])
        inc_info = check_known_incidents(inc_query, data_dir=self.data_dir)
        known_match = bool(inc_info.get("matched", False))

        sentiment = str(cloud_nlp.get("sentiment", "neutral"))
        neg_score = float((cloud_nlp.get("sentiment_scores") or {}).get("negative", 0.0))

        # Kalibracja priorytetu po polsku (ochrona przed pozorną pilnością vs ciche awarie)
        priority = str(sla_info.get("recommended_priority", "Średni"))
        if best_cat == "Awaria krytyczna" or entities.affected_scope == "cala_firma":
            priority = "Krytyczny"
        elif known_match and priority == "Niski":
            priority = "Średni"
        elif any(
            k in text_no_neg
            for k in (
                "pęknięty ekran",
                "matryca jest pęknięta",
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
        elif any(k in text_no_neg for k in ("w wolnej chwili", "w wolnym terminie", "na za dwa tygodnie", "w przyszłym tygodniu", "po zmianie stanowiska")):
            priority = "Niski"
        elif best_cat == "Sprzęt" and entities.affected_scope == "pojedynczy_uzytkownik":
            if any(k in text_no_neg for k in ("myszce", "myszka", "scroll", "baterii")):
                priority = "Niski"
            elif priority == "Niski":
                priority = "Średni"

        # Sprawdź czy jest aktywny incydent masowy dla frazy z tekstu
        if known_match and best_cat in {"Sieć i VPN", "Oprogramowanie"} and priority == "Średni" and entities.affected_scope != "pojedynczy_uzytkownik":
            priority = "Wysoki"

        sla_hours = int(sla_info.get("sla_target_hours", 8))
        esc_team = str(sla_info.get("escalation_team", "L1 Helpdesk"))
        workaround = ""
        if known_match and inc_info.get("incidents"):
            inc_first = inc_info["incidents"][0]
            workaround = f" Znany incydent {inc_first['incident_id']}: {inc_first['workaround']}"

        pii_found = bool(cloud_nlp.get("pii_entities"))
        pii_note = " Wykryto potencjalne dane PII — zalecana maska przed eskalacją." if pii_found else ""

        action = (
            f"Przypisać do zespołu {esc_team} (SLA {sla_hours} h, priorytet {priority})."
            f"{workaround}"
        )
        tone_prefix = (
            "Przepraszamy za utrudnienia i rozumiemy pilność sytuacji. "
            if sentiment == "negative" and neg_score >= 0.6
            else ""
        )
        draft_reply = (
            f"Dzień dobry, {tone_prefix}zgłoszenie zostało zakwalifikowane jako '{best_cat}' "
            f"(priorytet {priority}, czas reakcji SLA: {sla_hours} h) i przekazane do {esc_team}."
            f"{' Tymczasowe obejście: ' + inc_info['incidents'][0]['workaround'] if known_match and inc_info.get('incidents') else ''}"
        )

        tool_calls = [
            ToolCallRecord(
                tool_name="azure_ai_language_analyze",
                arguments={"tasks": ["Sentiment", "KeyPhrases", "NER", "PII"], "language": "pl"},
                result={
                    "sentiment": sentiment,
                    "negative_score": neg_score,
                    "key_phrases": key_phrases[:6],
                    "pii_detected": pii_found,
                },
            ),
            ToolCallRecord(
                tool_name="check_known_incidents",
                arguments={"system_name": inc_query},
                result=inc_info,
            ),
            ToolCallRecord(
                tool_name="lookup_sla_policy",
                arguments={"category": best_cat, "affected_scope": entities.affected_scope},
                result=sla_info,
            ),
        ]

        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant="azure_language_sla_hybrid",
            category=best_cat,
            priority=priority,
            entities=entities,
            summary=(
                f"Kategoria: {best_cat} | Sentyment Azure: {sentiment} ({neg_score:.2f}) | "
                f"Frazy: {', '.join(key_phrases[:4]) or 'brak'}."
            ),
            suggested_action=action,
            draft_reply=draft_reply,
            confidence_note=(
                f"Hybryda Azure AI Language + reguły SLA/negacje pl-PL.{pii_note}"
            ),
            azure_sentiment=sentiment,
            azure_sentiment_scores=cloud_nlp.get("sentiment_scores", {}),
            azure_key_phrases=key_phrases,
            azure_entities=cloud_nlp.get("entities", []),
            pii_detected=pii_found,
            known_incident_match=known_match,
            sla_target_hours=sla_hours,
            escalation_team=esc_team,
            tool_calls=tool_calls,
            latency_ms=latency_ms,
            text_records_used=int(cloud_nlp.get("text_records_used", 3)),
            estimated_cost_usd=0.0,
            cache_hit=False,
            model_name=f"azure-ai-language ({self.settings.region})",
        )

    @staticmethod
    def _result_from_dict(
        data: dict[str, Any],
        *,
        ticket: TicketInput,
        cache_hit: bool,
    ) -> TriageResult:
        raw_ent = data.get("entities") or {}
        entities = ExtractedEntities(
            system_name=str(raw_ent.get("system_name", "")),
            error_code=str(raw_ent.get("error_code", "")),
            device=str(raw_ent.get("device", "")),
            affected_scope=str(raw_ent.get("affected_scope", "pojedynczy_uzytkownik")),
        )
        tcs = [
            ToolCallRecord(
                tool_name=tc.get("tool_name", ""),
                arguments=tc.get("arguments", {}),
                result=tc.get("result", {}),
            )
            for tc in data.get("tool_calls", [])
        ]
        return TriageResult(
            ticket_id=ticket.ticket_id,
            title=ticket.title,
            department=ticket.department,
            variant=str(data.get("variant", "azure_language_sla_hybrid")),
            category=str(data.get("category", "Oprogramowanie")),
            priority=str(data.get("priority", "Średni")),
            entities=entities,
            summary=str(data.get("summary", "")),
            suggested_action=str(data.get("suggested_action", "")),
            draft_reply=str(data.get("draft_reply", "")),
            confidence_note=str(data.get("confidence_note", "")),
            azure_sentiment=str(data.get("azure_sentiment", "")),
            azure_sentiment_scores=dict(data.get("azure_sentiment_scores", {})),
            azure_key_phrases=list(data.get("azure_key_phrases", [])),
            azure_entities=list(data.get("azure_entities", [])),
            pii_detected=bool(data.get("pii_detected", False)),
            known_incident_match=bool(data.get("known_incident_match", False)),
            sla_target_hours=data.get("sla_target_hours"),
            escalation_team=str(data.get("escalation_team", "")),
            tool_calls=tcs,
            latency_ms=float(data.get("latency_ms", 0.0)),
            text_records_used=int(data.get("text_records_used", 0)),
            prompt_tokens=int(data.get("prompt_tokens", 0)),
            completion_tokens=int(data.get("completion_tokens", 0)),
            estimated_cost_usd=float(data.get("estimated_cost_usd", 0.0)),
            cache_hit=cache_hit,
            model_name=str(data.get("model_name", "")),
        )
