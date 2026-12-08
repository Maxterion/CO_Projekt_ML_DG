# Raport z ewaluacji systemu triage Helpdesk IT (Azure AI Language)

- Data wygenerowania: `2026-12-08T17:34:42.984650+00:00`
- Tryb wykonania: `azure_language_plus_baseline`
- Liczba rekordów testowych: `32`

## Porównanie wariantów

| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | Śr. czas [ms] | Rekordy Azure F0 | Błędy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| local_baseline | 71.88% | 0.6918 | 43.75% | 0.3721 | 0.7317 | 0.23 | 0 | 21 |
| azure_language_standard | 96.88% | 0.9644 | 62.50% | 0.6426 | 0.8000 | 346.29 | 128 | 13 |
| azure_language_sla_hybrid | 100.00% | 1.0000 | 87.50% | 0.8644 | 0.8000 | 331.81 | 128 | 4 |

## Przypadki testowe (pierwsze 15 rekordów — wariant `azure_language_sla_hybrid`)

| ID | Tytuł | Oczekiwana kat. | Otrzymana kat. | Oczekiwany prio. | Otrzymany prio. | Zgodność | Uwagi |
|---|---|---|---|---|---|---|---|
| EVAL-01 | Nie chodzi o hasło tylko o brak połączenia VP... | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-02 | PILNE: nie działa scroll w myszce bezprzewodo... | Sprzęt | Sprzęt | Niski | Niski | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-03 | Cały dział księgowości nie może wystawić fakt... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-04 | Reset MFA po utracie telefonu służbowego | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-05 | Brak głosu podczas rozmów na Microsoft Teams | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-06 | Pęknięty ekran w laptopie Dell Latitude 5430 | Sprzęt | Sprzęt | Wysoki | Wysoki | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-07 | Masowe wylogowania z poczty Exchange w całej ... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-08 | Prośba o nadanie uprawnień do raportów w Jira | Dostępy i konta | Dostępy i konta | Niski | Niski | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-09 | Brak internetu Wi-Fi na hali nr 2 | Sieć i VPN | Sieć i VPN | Wysoki | Wysoki | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-10 | Błąd 0x80070005 podczas instalacji aktualizac... | Oprogramowanie | Oprogramowanie | Wysoki | Wysoki | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-11 | Odblokowanie konta po urlopie w Active Direct... | Dostępy i konta | Dostępy i konta | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-12 | FortiClient nie łączy z bramką z domu | Sieć i VPN | Sieć i VPN | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. W |
| EVAL-13 | Drukarka HP LaserJet M404 nie pobiera papieru | Sprzęt | Sprzęt | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-14 | Excel zamyka się z błędem 0xC0000005 przy duż... | Oprogramowanie | Oprogramowanie | Średni | Średni | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |
| EVAL-15 | Podejrzenie ataku ransomware na serwerze plik... | Awaria krytyczna | Awaria krytyczna | Krytyczny | Krytyczny | TAK | Hybryda Azure AI Language + reguły SLA/negacje pl-PL. |

## Analiza błędnych przypadków (azure_language_sla_hybrid)

- **EVAL-20** (Wolne działanie sieci kablowej Ethernet na stanowisku PRD-12): kat `Sieć i VPN` -> `Sieć i VPN`, prio `Niski` -> `Średni`
- **EVAL-22** (Konfiguracja klienta VPN na nowym iPad Pro): kat `Sieć i VPN` -> `Sieć i VPN`, prio `Niski` -> `Średni`
- **EVAL-26** (Zmiana nazwiska i aktualizacja adresu e-mail konta AD): kat `Dostępy i konta` -> `Dostępy i konta`, prio `Niski` -> `Średni`
- **EVAL-29** (Rozłączanie sesji VPN w oddziale Szczecin dla całego zespołu): kat `Sieć i VPN` -> `Sieć i VPN`, prio `Wysoki` -> `Krytyczny`
