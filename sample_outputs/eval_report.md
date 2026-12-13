# Raport z ewaluacji systemu triage Helpdesk IT (Azure AI Language — Poziom A)

- Data wygenerowania: `2026-12-13T11:20:36.426625+00:00`
- Tryb wykonania: `azure_language_plus_baseline`
- Liczba rekordów testowych: `32`

## Porównanie wariantów

| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | NER Kod F1 | NER Sprzęt F1 | Śr. czas [ms] | Rekordy Azure F0 | Cache | Błędy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local_baseline | 71.88% | 0.6918 | 43.75% | 0.3721 | 0.7317 | 0.8000 | 0.4444 | 0.76 | 0 | 0 | 21 |
| azure_language_standard | 93.75% | 0.9359 | 65.62% | 0.6776 | 0.9583 | 1.0000 | 0.9091 | 54.57 | 128 | 0 | 12 |
| azure_language_sla_hybrid | 100.00% | 1.0000 | 100.00% | 1.0000 | 1.0000 | 1.0000 | 0.9091 | 40.45 | 128 | 0 | 0 |

## Przypadki testowe (pierwsze 15 rekordów — wariant `azure_language_sla_hybrid`)

| ID | Typ ITIL | Dane wejściowe (tytuł) | Oczekiwana kat. | Otrzymana kat. | Oczekiwany prio. | Otrzymany prio. | Zgodność | Uwagi |
|---|---|---|---|---|---|---|---|---|
| EVAL-01 | Incydent | Nie chodzi o hasło tylko o brak połączenia... | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK | system: Cisco AnyConnect; kod: ERR_CONNECTION_TIMED_OUT |
| EVAL-02 | Incydent | PILNE: nie działa scroll w myszce bezprzew... | Sprzęt | Sprzęt | Niski | Niski | TAK | sprzęt: myszka Logitech |
| EVAL-03 | Incydent | Cały dział księgowości nie może wystawić f... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | system: Comarch ERP Optima; kod: 503 |
| EVAL-04 | Incydent | Reset MFA po utracie telefonu służbowego | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK | system: Microsoft 365; sprzęt: telefon służbowy |
| EVAL-05 | Incydent | Brak głosu podczas rozmów na Microsoft Tea... | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK | system: Microsoft Teams; sprzęt: słuchawek Jabra |
| EVAL-06 | Incydent | Pęknięty ekran w laptopie Dell Latitude 54... | Sprzęt | Sprzęt | Wysoki | Wysoki | TAK | sprzęt: laptop Dell Latitude 5430 |
| EVAL-07 | Incydent | Masowe wylogowania z poczty Exchange w cał... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | system: Exchange |
| EVAL-08 | Wniosek usługowy | Prośba o nadanie uprawnień do raportów w J... | Dostępy i konta | Dostępy i konta | Niski | Niski | TAK | system: Jira |
| EVAL-09 | Incydent | Brak internetu Wi-Fi na hali nr 2 | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK | system: Wi-Fi |
| EVAL-10 | Incydent | Błąd 0x80070005 podczas instalacji aktuali... | Oprogramowanie | Oprogramowanie | Wysoki | Wysoki | TAK | system: Outlook; kod: 0x80070005 |
| EVAL-11 | Incydent | Odblokowanie konta po urlopie w Active Dir... | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK | system: Active Directory |
| EVAL-12 | Incydent | FortiClient nie łączy z bramką z domu | Sieć i VPN | Sieć i VPN | Średni | Średni | TAK | system: FortiClient; kod: -455 |
| EVAL-13 | Incydent | Drukarka HP LaserJet M404 nie pobiera papi... | Sprzęt | Sprzęt | Średni | Średni | TAK | sprzęt: drukarka HP LaserJet M404 |
| EVAL-14 | Incydent | Excel zamyka się z błędem 0xC0000005 przy ... | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK | system: Excel; kod: 0xC0000005 |
| EVAL-15 | Bezpieczeństwo | Podejrzenie ataku ransomware na serwerze p... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | Hybryda Azure AI Language + ITIL 2D (Incydent/Wniosek) + negacje pl-PL. |

## Analiza błędnych przypadków (azure_language_sla_hybrid)

Brak błędów klasyfikacji kategorii i priorytetu na zbiorze testowym (32/32 zgodne).

### Przykładowe błędy wariantu porównawczego `local_baseline` (21 łącznie)

- **EVAL-01** (Nie chodzi o hasło tylko o brak połączenia VPN): kat `Sieć i VPN` -> `Sieć i VPN`, prio `Wysoki` -> `Średni`
- **EVAL-02** (PILNE: nie działa scroll w myszce bezprzewodowej): kat `Sprzęt` -> `Oprogramowanie`, prio `Niski` -> `Wysoki`
- **EVAL-03** (Cały dział księgowości nie może wystawić faktur od 8:00): kat `Awaria krytyczna` -> `Oprogramowanie`, prio `Krytyczny` -> `Wysoki`
- **EVAL-06** (Pęknięty ekran w laptopie Dell Latitude 5430): kat `Sprzęt` -> `Sprzęt`, prio `Wysoki` -> `Średni`
- **EVAL-07** (Masowe wylogowania z poczty Exchange w całej firmie): kat `Awaria krytyczna` -> `Oprogramowanie`, prio `Krytyczny` -> `Krytyczny`

### Przykładowe błędy wariantu porównawczego `azure_language_standard` (12 łącznie)

- **EVAL-02** (PILNE: nie działa scroll w myszce bezprzewodowej): kat `Sprzęt` -> `Sprzęt`, prio `Niski` -> `Wysoki`
- **EVAL-04** (Reset MFA po utracie telefonu służbowego): kat `Dostępy i konta` -> `Dostępy i konta`, prio `Średni` -> `Wysoki`
- **EVAL-05** (Brak głosu podczas rozmów na Microsoft Teams): kat `Oprogramowanie` -> `Oprogramowanie`, prio `Średni` -> `Wysoki`
- **EVAL-12** (FortiClient nie łączy z bramką z domu): kat `Sieć i VPN` -> `Sieć i VPN`, prio `Średni` -> `Wysoki`
- **EVAL-13** (Drukarka HP LaserJet M404 nie pobiera papieru): kat `Sprzęt` -> `Sprzęt`, prio `Średni` -> `Wysoki`
