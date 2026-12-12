# Raport z ewaluacji systemu triage Helpdesk IT (Azure AI Language — Poziom A)

- Data wygenerowania: `2026-12-12T14:14:54.945137+00:00`
- Tryb wykonania: `azure_language_plus_baseline`
- Liczba rekordów testowych: `32`

## Porównanie wariantów

| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | NER Kod F1 | NER Sprzęt F1 | Śr. czas [ms] | Rekordy Azure F0 | Cache | Błędy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local_baseline | 71.88% | 0.6918 | 43.75% | 0.3721 | 0.7317 | 0.8000 | 0.4444 | 0.65 | 0 | 0 | 21 |
| azure_language_standard | 93.75% | 0.9359 | 65.62% | 0.6776 | 0.9583 | 1.0000 | 0.9091 | 62.57 | 128 | 0 | 12 |
| azure_language_sla_hybrid | 100.00% | 1.0000 | 100.00% | 1.0000 | 1.0000 | 1.0000 | 0.9091 | 38.26 | 128 | 0 | 0 |

## Przypadki testowe (pierwsze 15 rekordów — wariant `azure_language_sla_hybrid`)

| ID | Typ ITIL | Tytuł | Oczekiwana kat. | Otrzymana kat. | Oczekiwany prio. | Otrzymany prio. | Zgodność |
|---|---|---|---|---|---|---|---|
| EVAL-01 | Incydent | Nie chodzi o hasło tylko o brak połączenia... | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK |
| EVAL-02 | Incydent | PILNE: nie działa scroll w myszce bezprzew... | Sprzęt | Sprzęt | Niski | Niski | TAK |
| EVAL-03 | Incydent | Cały dział księgowości nie może wystawić f... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK |
| EVAL-04 | Incydent | Reset MFA po utracie telefonu służbowego | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK |
| EVAL-05 | Incydent | Brak głosu podczas rozmów na Microsoft Tea... | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK |
| EVAL-06 | Incydent | Pęknięty ekran w laptopie Dell Latitude 54... | Sprzęt | Sprzęt | Wysoki | Wysoki | TAK |
| EVAL-07 | Incydent | Masowe wylogowania z poczty Exchange w cał... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK |
| EVAL-08 | Wniosek usługowy | Prośba o nadanie uprawnień do raportów w J... | Dostępy i konta | Dostępy i konta | Niski | Niski | TAK |
| EVAL-09 | Incydent | Brak internetu Wi-Fi na hali nr 2 | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK |
| EVAL-10 | Incydent | Błąd 0x80070005 podczas instalacji aktuali... | Oprogramowanie | Oprogramowanie | Wysoki | Wysoki | TAK |
| EVAL-11 | Incydent | Odblokowanie konta po urlopie w Active Dir... | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK |
| EVAL-12 | Incydent | FortiClient nie łączy z bramką z domu | Sieć i VPN | Sieć i VPN | Średni | Średni | TAK |
| EVAL-13 | Incydent | Drukarka HP LaserJet M404 nie pobiera papi... | Sprzęt | Sprzęt | Średni | Średni | TAK |
| EVAL-14 | Incydent | Excel zamyka się z błędem 0xC0000005 przy ... | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK |
| EVAL-15 | Bezpieczeństwo | Podejrzenie ataku ransomware na serwerze p... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK |

## Analiza błędnych przypadków (azure_language_sla_hybrid)

Brak błędów klasyfikacji kategorii i priorytetu na zbiorze testowym (32/32 zgodne).
