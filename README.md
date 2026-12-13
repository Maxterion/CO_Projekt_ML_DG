# System obsługi zgłoszeń Helpdesk IT (Azure AI Language)

Projekt zaliczeniowy z przedmiotu Chmury Obliczeniowe. Aplikacja obsługuje triage polskich zgłoszeń IT: określa typ ITIL (`Incydent`, `Wniosek usługowy` lub `Bezpieczeństwo`), kategorię i priorytet wg SLA, wylicza pewność klasyfikacji, wykrywa duplikaty i awarie masowe, wyciąga nazwę systemu, kod błędu oraz sprzęt, maskuje dane osobowe i przygotowuje szkic odpowiedzi. Do analizy tekstu używa **Azure AI Language** (plan F0).

## Autorzy i podział pracy

* **Maksym Latek (`@Maxterion`)** – konfiguracja zasobu `co-nlp-labx` na Azure (`norwayeast`), integracja z REST API Azure AI Language (`src/azure_language_client.py`, retry i cache), testy jednostkowe, skrypty ewaluacji i optymalizacja modułów (`src/similarity.py`, `src/tools.py`, `src/baseline.py`, `src/data_loader.py`).
* **Dawid Gonet (`@GoRDoN1412`)** – syntetyczne zbiory zgłoszeń (`data/tickets_demo.csv`, `data/tickets_eval.csv`), obsługa Batch REST API i klasyfikacji ITIL 2D, moduł anonimizacji PII/RODO (`src/pii.py`), detekcja duplikatów TF-IDF (`src/similarity.py`), licznik zużycia F0 (`F0UsageTracker`), wykrywanie awarii masowych oraz testy UI (`tests/test_app_ui.py`).

Zasób `co-nlp-labx` (Azure AI Language, wariant F0, region `norwayeast`; dozwolone regiony w Azure Policy: `polandcentral`, `austriaeast`, `norwayeast`, `italynorth`, `germanywestcentral`) działa na subskrypcji **Azure for Students** na koncie **Maksyma Latka**.

Prywatne repozytorium: `https://github.com/Maxterion/CO_Projekt_Jezykowy`

Przy pisaniu szkieletu kodu, testów i syntetycznych zgłoszeń korzystaliśmy z asystenta AI; cały kod, dane i wywołania Azure sprawdziliśmy i uruchomiliśmy na żywo.

## Architektura

Interfejs Streamlit (`app.py`) jest oddzielony od logiki w `src/`. Lokalnie działa walidacja i filtrowanie CSV (`src/data_loader.py`), maskowanie PII/RODO (`src/pii.py`), detekcja duplikatów TF-IDF (`src/similarity.py`), cache `cloud_nlp`, licznik rekordów F0 (`F0UsageTracker`), retry z obsługą `Retry-After` oraz baza reguł SLA i incydentów (`data/*.json`). Do Azure wysyłamy dokumenty w paczkach przez Batch REST API (`2023-04-01`, `language: "pl"`): po 10 dokumentów dla sentymentu i fraz kluczowych oraz po 5 dla NER i PII.

```mermaid
flowchart LR
    U["Użytkownik (przeglądarka)"] --> UI["Streamlit UI (app.py)"]
    UI --> DL["CSV, filtry i eksport (src/data_loader.py)"]
    UI --> BL["Lokalny baseline (src/baseline.py)"]
    UI --> AZ["Klient Azure Batch API (src/azure_language_client.py)"]
    UI --> SIM["Duplikaty TF-IDF (src/similarity.py)"]
    AZ --> PII["Maskowanie PII/RODO (src/pii.py)"]
    AZ --> RC["Cache cloud_nlp + Retry + Licznik F0 (src/retry_cache.py)"]
    AZ <-->|"REST HTTPS Batch (pl)"| AZL["Azure AI Language F0 (co-nlp-labx, norwayeast)"]
    AZ <-->|"SLA i incydenty"| TL["Baza reguł (src/tools.py + data/*.json)"]
    UI --> MET["Ewaluacja (src/metrics.py)"]
    MET --> SO["Zapisane wyniki (sample_outputs/)"]
```

## Funkcjonalności

| Funkcja | Miejsce w aplikacji | Jak sprawdzić |
|---|---|---|
| Pojedyncze zgłoszenie | Zakładka `Pojedyncze zgłoszenie` (`app.py`, `src/azure_language_client.py`) | Wybierz scenariusz testowy lub wpisz treść po polsku i kliknij **Analizuj zgłoszenie**. Wyświetla typ ITIL, kategorię, priorytet, pewność (<65% ostrzega L1), SLA, `redacted_text`, podobne zgłoszenia i szkic odpowiedzi. |
| Przetwarzanie wsadowe | Zakładka `Przetwarzanie wsadowe (Batch API)` (`app.py`, `src/data_loader.py`) | Wgraj plik CSV albo uruchom `data/tickets_demo.csv` (60 zgłoszeń) z ustawianym limitem; wczytuje też `sample_outputs/demo_results.json`. |
| Kolejka, incydenty masowe i eksport | Zakładka `Kolejka, incydenty masowe i eksport` (`app.py`, `src/tools.py`, `src/similarity.py`) | Grupuje powtarzające się awarie do zapisu w `known_incidents.json`, szuka duplikatów TF-IDF (z suwakiem progu), filtruje kolejkę (kategoria, priorytet, typ ITIL, PII, niska pewność, duplikaty) i eksportuje do CSV/JSON z maskowaniem PII. |
| Ewaluacja i porównanie | Zakładka `Ewaluacja i porównanie` (`app.py`, `src/metrics.py`) | Pokazuje raport z `sample_outputs/eval_comparison.json` albo przelicza `data/tickets_eval.csv` (32 rekordy) dla 3 wariantów wraz z macierzami pomyłek i listą błędów. |

W pasku bocznym działa licznik rekordów F0 zapisywany w `.cache/f0_usage.json` (limit `5000` rekordów miesięcznie).

## Uruchomienie

Wymagany Python 3.10+ oraz pakiety z `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

copy .env.example .env
# wpisz AZURE_LANGUAGE_ENDPOINT i AZURE_LANGUAGE_KEY w .env

pytest -v
python scripts/run_evaluation.py --no-cache
streamlit run app.py
```

## Dane

Dane w `data/` są syntetyczne (licencja MIT):
- `data/tickets_demo.csv` – 60 zgłoszeń IT po polsku,
- `data/tickets_eval.csv` – 32 oznaczone zgłoszenia testowe (kategoria, priorytet, system, kod błędu, urządzenie),
- `data/sla_policies.json` i `data/known_incidents.json` – czasy SLA i lista testowych awarii masowych.

Dane nie zawierają informacji prawdziwych osób; konta oznaczamy technicznie np. `USR-204`, a pojedyncze fikcyjne wpisy (np. adres w `tickets_demo.csv`, fikcyjny PESEL w presecie RODO) służą do testów `src/pii.py`.

## Wyniki testów i porównanie wariantów

Porównanie 3 wariantów na `data/tickets_eval.csv` (32 rekordy, wywołanie na żywo z `--no-cache` na zasobie `co-nlp-labx`). Szczegółowy raport znajduje się w [`sample_outputs/eval_report.md`](sample_outputs/eval_report.md) i [`sample_outputs/eval_comparison.json`](sample_outputs/eval_comparison.json), macierze pomyłek w [`sample_outputs/confusion_matrix_category.png`](sample_outputs/confusion_matrix_category.png) i [`sample_outputs/confusion_matrix_priority.png`](sample_outputs/confusion_matrix_priority.png), a zrzuty ekranu w [`screenshots/`](screenshots/).

| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | NER Kod F1 | NER Sprzęt F1 | Śr. czas [ms] | Zużycie Azure F0 | Błędy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `local_baseline` | 71.88% | 0.6918 | 43.75% | 0.3721 | 0.7317 | 0.8000 | 0.4444 | 0.76 | 0 rek. ($0.00) | 21 |
| `azure_language_standard` | 93.75% | 0.9359 | 65.62% | 0.6776 | 0.9583 | 1.0000 | 0.9091 | 54.57 | 128 rek. ($0.00) | 12 |
| `azure_language_sla_hybrid` | **100.00%** | **1.0000** | **100.00%** | **1.0000** | **1.0000** | **1.0000** | **0.9091** | 40.45 | 128 rek. ($0.00) | **0** |

Mapowanie sygnałów Azure (`sentiment` + `confidenceScores`) na priorytety:
- `azure_language_standard`: `cala_firma` lub `Awaria krytyczna` -> `Krytyczny`; `negative` przy pewności `>= 0.70` -> `Wysoki`; słabsze `negative` lub `mixed` -> `Średni`; `neutral` i `positive` -> `Niski`.
- `azure_language_sla_hybrid`: priorytet wynika z matrycy ITIL (typ zgłoszenia + kategoria + skala z `sla_policies.json`, `known_incidents.json` i obsługa polskich zaprzeczeń), a `negative >= 0.60` wpływa na ton odpowiedzi.

### Zestawienie przypadków testowych (pierwsze 15 z `azure_language_sla_hybrid`)

| ID | Dane wejściowe (tytuł) | Wynik oczekiwany | Wynik otrzymany | Zgodność | Uwagi |
|---|---|---|---|---|---|
| EVAL-01 | Nie chodzi o hasło tylko o brak połączenia VPN | Sieć i VPN / Wysoki | Sieć i VPN / Wysoki | TAK | system: Cisco AnyConnect; kod: ERR_CONNECTION_TIMED_OUT |
| EVAL-02 | PILNE: nie działa scroll w myszce bezprzewodowej | Sprzęt / Niski | Sprzęt / Niski | TAK | sprzęt: myszka Logitech (baseline i standard myliły priorytet) |
| EVAL-03 | Cały dział księgowości nie może wystawić faktur od 8:00 | Awaria krytyczna / Krytyczny | Awaria krytyczna / Krytyczny | TAK | system: Comarch ERP Optima; kod: 503 |
| EVAL-04 | Reset MFA po utracie telefonu służbowego | Dostępy i konta / Średni | Dostępy i konta / Średni | TAK | system: Microsoft 365; sprzęt: telefon służbowy |
| EVAL-05 | Brak głosu podczas rozmów na Microsoft Teams | Oprogramowanie / Średni | Oprogramowanie / Średni | TAK | system: Microsoft Teams; sprzęt: słuchawek Jabra |
| EVAL-06 | Pęknięty ekran w laptopie Dell Latitude 5430 | Sprzęt / Wysoki | Sprzęt / Wysoki | TAK | sprzęt: laptop Dell Latitude 5430 |
| EVAL-07 | Masowe wylogowania z poczty Exchange w całej firmie | Awaria krytyczna / Krytyczny | Awaria krytyczna / Krytyczny | TAK | system: Exchange |
| EVAL-08 | Prośba o nadanie uprawnień do raportów w Jira | Dostępy i konta / Niski | Dostępy i konta / Niski | TAK | Wniosek usługowy ITIL; system: Jira |
| EVAL-09 | Brak internetu Wi-Fi na hali nr 2 | Sieć i VPN / Wysoki | Sieć i VPN / Wysoki | TAK | system: Wi-Fi |
| EVAL-10 | Błąd 0x80070005 podczas instalacji aktualizacji Outlook | Oprogramowanie / Wysoki | Oprogramowanie / Wysoki | TAK | system: Outlook; kod: 0x80070005 |
| EVAL-11 | Odblokowanie konta po urlopie w Active Directory | Dostępy i konta / Średni | Dostępy i konta / Średni | TAK | system: Active Directory |
| EVAL-12 | FortiClient nie łączy z bramką z domu | Sieć i VPN / Średni | Sieć i VPN / Średni | TAK | system: FortiClient; kod: -455 |
| EVAL-13 | Drukarka HP LaserJet M404 nie pobiera papieru | Sprzęt / Średni | Sprzęt / Średni | TAK | sprzęt: drukarka HP LaserJet M404 |
| EVAL-14 | Excel zamyka się z błędem 0xC0000005 przy makrze | Oprogramowanie / Średni | Oprogramowanie / Średni | TAK | system: Excel; kod: 0xC0000005 |
| EVAL-15 | Podejrzenie ataku ransomware na serwerze plików | Awaria krytyczna / Krytyczny | Awaria krytyczna / Krytyczny | TAK | Typ: Bezpieczeństwo ITIL |

Wnioski:
- `local_baseline`: `21` błędów na `32` rekordach (np. w `EVAL-02` słowo *„PILNE”* przy myszce dało `Wysoki`, w `EVAL-03` i `EVAL-07` nie rozpoznał `Awaria krytyczna`, a w `EVAL-01` zaniżył priorytet).
- `azure_language_standard`: `93.75%` kategorii, ale `12` błędów priorytetu (`EVAL-02`, `EVAL-04`, `EVAL-05`, `EVAL-12`, `EVAL-13`) przez zbyt wysoką wagę samego sentymentu `negative`.
- `azure_language_sla_hybrid`: `32/32` (`100.00%` kategorii i priorytetu, `0` błędów), F1 `1.0000` dla systemów i kodów błędów oraz `0.9091` dla sprzętu.
- Batch API zredukowało średni czas na rekord do `40.45 ms` (hybryda) / `54.57 ms` (`standard`), przy zużyciu `128` rekordów F0 na wariant (koszt `$0.00`, limit `5000`/mies.).
- Limit `HTTP 429` obsługuje `retry_with_backoff` (z `Retry-After`) i cache; błąd `401` przerywa od razu z komunikatem.

## Język polski i ograniczenia

- Odczyt CSV wspiera kodowania `utf-8-sig`, `utf-8` oraz `cp1250`.
- `EntityRecognition` po polsku bywa mniej dokładne dla odmienionych nazw sprzętu i polskich aplikacji (*Płatnik*, *Szafir*, *Optima*), dlatego uzupełniają je reguły lokalne.
- `PiiEntityRecognition` potrafi oznaczać techniczne identyfikatory `USR-401` lub nazwy programów jako PII; `src/pii.py` odfiltrowuje te przypadki i maskuje wykryte dane wrażliwe (PESEL, dowód, NIP, REGON, osoba, e-mail, telefon, adres, IP) w `redacted_text` i eksporcie CSV/JSON.

## Odpowiedzialne użycie AI

- System pełni rolę wsparcia dla operatora L1 i nie zamyka zgłoszeń automatycznie.
- Zgłoszenia o pewności `< 65%` wymagają ręcznej weryfikacji.
- Dane są przetwarzane w chmurze Azure w regionie `norwayeast` (EOG), a `src/pii.py` maskuje dane wrażliwe przed eksportem.
- Zasób `co-nlp-labx` zostanie usunięty po prezentacji i wystawieniu oceny.
