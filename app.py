"""Interfejs Streamlit aplikacji IT Helpdesk Triage (Azure AI Language — Poziom A)."""

from __future__ import annotations

from dataclasses import replace
import json
import time

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from src.azure_language_client import AzureLanguageTriageClient
from src.baseline import LocalHeuristicClassifier
from src.config import (
    DATA_DIR,
    DEFAULT_CACHE_PATH,
    DEFAULT_USAGE_PATH,
    F0_MONTHLY_RECORD_LIMIT,
    SAMPLE_OUTPUTS_DIR,
    load_settings,
)
from src.data_loader import (
    export_results_csv_bytes,
    export_results_json_bytes,
    filter_results,
    load_eval_dataframe,
    load_tickets_csv,
    mask_results_pii,
    results_to_dataframe,
)
from src.metrics import evaluate_variant_predictions
from src.models import (
    CATEGORIES,
    PRIORITIES,
    TICKET_TYPES,
    AppInputError,
    AzureAuthError,
    AzureConfigurationError,
    AzureRateLimitError,
    AzureServiceError,
    TicketInput,
    TriageResult,
)
from src.retry_cache import F0UsageTracker, ResponseCache
from src.similarity import (
    DEFAULT_DUPLICATE_THRESHOLD,
    analyze_queue_duplicates,
    find_similar_in_queue,
)
from src.tools import (
    check_known_incidents,
    detect_emerging_incidents,
    lookup_sla_policy,
    register_known_incident,
)

st.set_page_config(
    page_title="IT Helpdesk Triage — Azure AI Language",
    page_icon=":material/build:",
    layout="wide",
)

_SINGLE_PRESETS: dict[str, dict[str, str]] = {
    "Awaria działowa ERP (Incydent masowy)": {
        "ticket_id": "LIVE-001",
        "department": "Księgowość",
        "title": "Błąd 503 w Comarch ERP Optima dla całego działu",
        "description": (
            "Od godziny 9:00 cały zespół księgowości (12 osób) nie może otworzyć "
            "Comarch ERP Optima i otrzymuje komunikat HTTP 503 Service Unavailable."
        ),
    },
    "Wniosek usługowy ITIL (Nowe konto M365)": {
        "ticket_id": "LIVE-002",
        "department": "HR",
        "title": "Prośba o utworzenie konta dla nowego analityka od przyszłego tygodnia",
        "description": (
            "Prosimy o założenie konta Microsoft 365 oraz nadanie uprawnień do raportów "
            "Power BI dla nowego pracownika w wolnym terminie przed 22.12."
        ),
    },
    "Zgłoszenie z danymi wrażliwymi RODO/PII (Redakcja PII)": {
        "ticket_id": "LIVE-003",
        "department": "Kadry",
        "title": "Zablokowane logowanie SAP GUI po zmianie danych pracownika",
        "description": (
            "Pracownik Jan Kowalski (PESEL 92051412345, tel. +48 601 234 567, "
            "e-mail: jan.kowalski@firma.pl) wpisuje tymczasowe hasło: TajneHaslo2026! "
            "i otrzymuje błąd WSAETIMEDOUT w SAP GUI."
        ),
    },
    "Zgłoszenie niejednoznaczne (Niska pewność / Weryfikacja L1)": {
        "ticket_id": "LIVE-004",
        "department": "Administracja",
        "title": "Dziwne zachowanie stanowiska po przeprowadzce biurka",
        "description": (
            "Po przeniesieniu laptopa do innego pokoju przy otwieraniu aplikacji pojawia się "
            "okienko z pytaniem o hasło i chwilę mruga sieć, trudno określić źródło."
        ),
    },
}


def _load_sample_demo_results() -> list[TriageResult]:
    sample_file = SAMPLE_OUTPUTS_DIR / "demo_results.json"
    if not sample_file.exists():
        return []
    try:
        raw = json.loads(sample_file.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        return [TriageResult.from_dict(item) for item in raw if isinstance(item, dict)]
    except (OSError, json.JSONDecodeError):
        return []


def _load_sample_eval_comparison() -> dict | None:
    sample_file = SAMPLE_OUTPUTS_DIR / "eval_comparison.json"
    if not sample_file.exists():
        return None
    try:
        parsed = json.loads(sample_file.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _analyze_one(
    ticket: TicketInput,
    variant: str,
    use_cache: bool,
    settings,
    cache: ResponseCache,
    usage_tracker: F0UsageTracker,
) -> TriageResult:
    if variant == "local_baseline":
        return LocalHeuristicClassifier(data_dir=DATA_DIR).analyze_ticket(ticket)
    client = AzureLanguageTriageClient(
        settings,
        cache=cache,
        usage_tracker=usage_tracker,
        data_dir=DATA_DIR,
    )
    return client.analyze_ticket(ticket, variant=variant, use_cache=use_cache)


def _analyze_batch(
    tickets: list[TicketInput],
    variant: str,
    use_cache: bool,
    settings,
    cache: ResponseCache,
    usage_tracker: F0UsageTracker,
    progress_callback=None,
) -> list[TriageResult]:
    if variant == "local_baseline":
        return LocalHeuristicClassifier(data_dir=DATA_DIR).analyze_tickets_batch(
            tickets,
            progress_callback=progress_callback,
        )
    client = AzureLanguageTriageClient(
        settings,
        cache=cache,
        usage_tracker=usage_tracker,
        data_dir=DATA_DIR,
    )
    return client.analyze_tickets_batch(
        tickets,
        variant=variant,
        use_cache=use_cache,
        progress_callback=progress_callback,
    )


def _relink_queue_with_known_incidents(
    queue: list[TriageResult],
    *,
    data_dir=DATA_DIR,
) -> list[TriageResult]:
    """Przelicza dopasowanie known_incidents.json na biezacej kolejce w pamieci (0 zapytan Azure)."""
    updated: list[TriageResult] = []
    for res in queue:
        lookup_sys = res.entities.system_name or (
            f"Błąd {res.entities.error_code}" if res.entities.error_code else ""
        )
        inc_info = check_known_incidents(
            lookup_sys,
            data_dir=data_dir,
            context_text=f"{res.title} {res.entities.error_code} {' '.join(res.azure_key_phrases)}",
            ticket_type=res.ticket_type,
        )
        matched = bool(inc_info.get("matched", False))
        if not matched or res.known_incident_match:
            updated.append(res)
            continue

        sla_info = lookup_sla_policy(
            res.category,
            res.entities.affected_scope,
            data_dir=data_dir,
            ticket_type=res.ticket_type,
        )
        new_prio = res.priority
        if new_prio == "Niski":
            new_prio = "Średni"
        elif (
            res.category in {"Sieć i VPN", "Oprogramowanie"}
            and new_prio == "Średni"
            and res.entities.affected_scope != "pojedynczy_uzytkownik"
        ):
            new_prio = "Wysoki"

        inc_first = inc_info["incidents"][0]
        new_action = (
            f"{res.suggested_action} Znany incydent {inc_first['incident_id']}: {inc_first['workaround']}"
        )
        new_reply = f"{res.draft_reply} Tymczasowe obejście: {inc_first['workaround']}"
        updated.append(
            replace(
                res,
                priority=new_prio,
                known_incident_match=True,
                sla_target_hours=res.sla_target_hours or int(sla_info.get("sla_target_hours", 8)),
                suggested_action=new_action,
                draft_reply=new_reply,
            )
        )
    return updated


def _render_result_card(res: TriageResult) -> None:
    col_t, col1, col2, col_conf, col3, col4 = st.columns(6)
    col_t.metric("Typ ITIL", res.ticket_type, border=True)
    col1.metric("Kategoria", res.category, border=True)
    col2.metric("Priorytet", res.priority, border=True)
    col_conf.metric("Pewność AI", f"{res.confidence_score:.0%}", border=True)
    col3.metric("SLA / Zespół", f"{res.sla_target_hours or '-'} h | {res.escalation_team or '-'}", border=True)
    col4.metric("Czas / Rekordy F0", f"{res.latency_ms:.0f} ms | {res.text_records_used} rek.", border=True)

    if res.needs_human_review:
        st.warning(
            f"Wskaźnik pewności wynosi **{res.confidence_score:.0%}** (< 65%) — zgłoszenie niejednoznaczne lub o słabych sygnałach domenowych. Zalecana ręczna weryfikacja przez operatora L1.",
            icon=":material/person_alert:",
            title="Wymagana weryfikacja człowieka (niska pewność klasyfikacji)",
        )
    if res.duplicate_of:
        st.info(
            f"Zgłoszenie wykazuje wysokie podobieństwo treści (**{res.similarity_score:.0%}**) do wcześniejszego zgłoszenia `{res.duplicate_of}`.",
            icon=":material/content_copy:",
            title="Wykryto potencjalny duplikat w kolejce",
        )
    if res.known_incident_match:
        st.warning(
            "Zgłoszenie pasuje do aktywnej awarii masowej w bazie `known_incidents.json`.",
            icon=":material/report_problem:",
            title="Powiązanie z incydentem masowym",
        )
    if res.pii_detected:
        cats_label = ", ".join(res.pii_categories) if res.pii_categories else "PII"
        st.warning(
            f"Wykryte kategorie: `{cats_label}`. Poniżej wygenerowano zanonimizowaną wersję treści (`redacted_text`) gotową do bezpiecznej eskalacji i eksportu.",
            icon=":material/shield_lock:",
            title="Aktywna anonimizacja danych wrażliwych (PII)",
        )
        if res.redacted_text:
            st.code(res.redacted_text, language="text")

    st.caption(
        f"Wariant: `{res.variant}` | Usługa: `{res.model_name}` | "
        f"Sentyment Azure: `{res.azure_sentiment or '-'}` | "
        f"Rozmiar paczki API: `{res.batch_size}` | "
        f"Cache `cloud_nlp`: {'TAK (0 rek. F0)' if res.cache_hit else 'NIE'}"
    )

    e_col1, e_col2 = st.columns(2)
    with e_col1:
        st.markdown("**Wyodrębnione pola i sygnały Azure AI Language:**")
        st.json(
            {
                "typ_itil": res.ticket_type,
                "pewnosc_klasyfikacji": res.confidence_score,
                "wymaga_weryfikacji_l1": res.needs_human_review,
                "duplikat_wobec": res.duplicate_of or None,
                "pola_zgloszenia": res.entities.to_dict(),
                "azure_sentyment": res.azure_sentiment,
                "azure_pewnosc_sentymentu": res.azure_sentiment_scores,
                "azure_frazy_kluczowe": res.azure_key_phrases,
                "wykryte_kategorie_pii": res.pii_categories,
            }
        )
    with e_col2:
        st.markdown("**Podsumowanie i rekomendacja:**")
        st.markdown(f"**Podsumowanie:** {res.summary}")
        st.markdown(f"**Akcja dla technika:** {res.suggested_action}")
        if res.confidence_note:
            st.caption(f"Uwaga: {res.confidence_note}")
        if res.azure_entities:
            with st.expander(f"Surowe encje Azure NER ({len(res.azure_entities)})"):
                st.json(res.azure_entities)

    st.markdown("**Szkic odpowiedzi do użytkownika:**")
    st.info(res.draft_reply or "Brak szkicu odpowiedzi.", icon=":material/mail:")

    if res.tool_calls:
        with st.expander(f"Ślad potoku przetwarzania ({len(res.tool_calls)} kroki)"):
            for idx, tc in enumerate(res.tool_calls, start=1):
                st.markdown(f"**{idx}. `{tc.tool_name}`**")
                st.json({"argumenty": tc.arguments, "wynik": tc.result})


def _plot_confusion_matrix(matrix: list[list[int]], labels: list[str], title: str):
    fig, ax = plt.subplots(figsize=(6, 4.5))
    im = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8)
    ax.set_yticklabels(labels, fontsize=8)
    ax.set_xlabel("Predykcja")
    ax.set_ylabel("Prawda odniesienia")
    ax.set_title(title, fontsize=10)
    for i in range(len(labels)):
        for j in range(len(labels)):
            val = matrix[i][j]
            ax.text(j, i, str(val), ha="center", va="center", color="black", fontsize=9)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    return fig


def main() -> None:
    settings = load_settings()
    cache = ResponseCache(DEFAULT_CACHE_PATH)
    usage_tracker = F0UsageTracker(DEFAULT_USAGE_PATH, monthly_limit=F0_MONTHLY_RECORD_LIMIT)

    if "queue_results" not in st.session_state:
        st.session_state["queue_results"] = _load_sample_demo_results()

    default_preset = _SINGLE_PRESETS["Awaria działowa ERP (Incydent masowy)"]
    if "single_ticket_id" not in st.session_state:
        st.session_state["single_ticket_id"] = default_preset["ticket_id"]
        st.session_state["single_department"] = default_preset["department"]
        st.session_state["single_title"] = default_preset["title"]
        st.session_state["single_description"] = default_preset["description"]

    st.title("Inteligentny triage zgłoszeń Helpdesk IT")
    st.caption(
        "Dwuwymiarowa klasyfikacja ITIL (`Incydent` / `Wniosek usługowy` / `Bezpieczeństwo`), batching REST API, "
        "aktywna anonimizacja PII w języku polskim (`pl`) oraz detekcja narastających awarii masowych na **Azure AI Language (F0)**."
    )

    with st.sidebar:
        st.header("Konfiguracja Azure")
        if settings.is_configured:
            st.success(
                f"Zasób aktywny (`{settings.region}`, plan F0)",
                icon=":material/cloud_done:",
                title="Azure AI Language gotowe",
            )
        else:
            st.warning(
                "Brak kluczy Azure w `.env`. Dostępny lokalny baseline oraz podgląd zapisanych wyników (`sample_outputs/`).",
                icon=":material/cloud_off:",
                title="Tryb offline / demo",
            )

        selected_variant = st.selectbox(
            "Wariant analizy",
            options=["azure_language_sla_hybrid", "azure_language_standard", "local_baseline"],
            format_func=lambda v: {
                "azure_language_sla_hybrid": "Azure Language: Hybryda ITIL 2D + PII + SLA",
                "azure_language_standard": "Azure Language: Standard (frazy + sentyment)",
                "local_baseline": "Lokalny baseline (heurystyka)",
            }[v],
            key="selected_variant",
        )
        use_cache = st.checkbox(
            "Współdzielony cache `cloud_nlp`",
            value=settings.enable_cache,
            key="use_cache",
            help="Cache przechowuje surowe sygnały NLP z Azure (współdzielone między wariantami), a reguły SLA i incydenty przelicza na żywo.",
        )
        st.caption(f"Wpisy dokumentów w cache `cloud_nlp`: **{len(cache)}**")
        if st.button("Wyczyść cache odpowiedzi", icon=":material/delete:", width="stretch", key="clear_cache_btn"):
            cache.clear()
            st.success("Cache odpowiedzi został wyczyszczony.")

        st.divider()
        sidebar_metrics_slot = st.container()

    tab_single, tab_batch, tab_queue, tab_eval = st.tabs(
        [
            ":material/confirmation_number: Pojedyncze zgłoszenie",
            ":material/upload_file: Przetwarzanie wsadowe (Batch API)",
            ":material/playlist_add_check: Kolejka, incydenty masowe i eksport",
            ":material/analytics: Ewaluacja i porównanie",
        ]
    )

    with tab_single:
        st.subheader("Analiza pojedynczego zgłoszenia IT")
        p_col1, p_col2 = st.columns([3, 1], vertical_alignment="bottom")
        chosen_preset = p_col1.selectbox(
            "Szybki scenariusz testowy",
            options=list(_SINGLE_PRESETS.keys()),
            key="preset_selector",
        )
        if p_col2.button("Wczytaj scenariusz", icon=":material/content_paste:", width="stretch", key="load_preset_btn"):
            preset_data = _SINGLE_PRESETS[chosen_preset]
            st.session_state["single_ticket_id"] = preset_data["ticket_id"]
            st.session_state["single_department"] = preset_data["department"]
            st.session_state["single_title"] = preset_data["title"]
            st.session_state["single_description"] = preset_data["description"]

        with st.form("single_ticket_form"):
            c1, c2 = st.columns([1, 2])
            ticket_id = c1.text_input("ID zgłoszenia", key="single_ticket_id")
            department = c2.text_input("Dział", key="single_department")
            title = st.text_input("Tytuł zgłoszenia", key="single_title")
            description = st.text_area("Opis zgłoszenia (po polsku)", height=130, key="single_description")
            submitted = st.form_submit_button(
                "Analizuj zgłoszenie",
                icon=":material/play_arrow:",
                type="primary",
                key="single_submit_btn",
            )

        if submitted:
            ticket = TicketInput(
                ticket_id=ticket_id.strip() or "LIVE-001",
                title=title,
                description=description,
                department=department.strip() or "Nieokreślony",
            )
            try:
                with st.spinner("Trwa równoległa analiza zadań w Azure AI Language..."):
                    result = _analyze_one(ticket, selected_variant, use_cache, settings, cache, usage_tracker)
                st.session_state["last_single_result"] = result
            except (
                AppInputError,
                AzureConfigurationError,
                AzureAuthError,
                AzureRateLimitError,
                AzureServiceError,
            ) as exc:
                st.error(f"Nie udało się przeanalizować zgłoszenia: {exc}", icon=":material/error:")

        if "last_single_result" in st.session_state:
            single_res: TriageResult = st.session_state["last_single_result"]
            _render_result_card(single_res)
            similar_matches = find_similar_in_queue(
                single_res,
                st.session_state["queue_results"],
                threshold=0.38,
                top_k=3,
            )
            if similar_matches:
                with st.container(border=True):
                    st.markdown("#### :material/content_copy: Podobne lub zduplikowane zgłoszenia w bieżącej kolejce")
                    st.caption(
                        "Porównanie semantyczne TF-IDF (n-gramy znakowe `char_wb` + frazy Azure) względem kolejki zgłoszeń."
                    )
                    st.dataframe(
                        pd.DataFrame(similar_matches)[
                            ["ticket_id", "similarity_pct", "title", "category", "priority", "department"]
                        ],
                        hide_index=True,
                        alt="Tabela najbardziej podobnych zgłoszeń wykrytych w kolejce",
                    )

    with tab_batch:
        st.subheader("Przetwarzanie wsadowe z pliku CSV (wielodokumentowy Batch REST API)")
        st.markdown(
            "Wgraj plik CSV z kolumnami `ticket_id, title, description` (opcjonalnie `department`) "
            "lub przetestuj zbiór demonstracyjny `data/tickets_demo.csv` (60 zgłoszeń). "
            "Klient grupuje dokumenty w paczki API (`10` dok./żądanie dla Sentiment i KeyPhrases, "
            "`5` dok./żądanie dla NER i PII) i pomija rekordy obecne w cache `cloud_nlp`."
        )

        col_up, col_demo = st.columns(2)
        uploaded_file = col_up.file_uploader("Wybierz plik CSV", type=["csv"], key="batch_csv_uploader")
        max_rows = col_demo.number_input(
            "Limit rekordów do przetworzenia w przebiegu",
            min_value=1,
            max_value=200,
            value=60,
            help="Pozwala kontrolować zużycie limitu F0 podczas testów.",
            key="batch_max_rows",
        )

        b1, b2, b3 = st.columns(3)
        run_uploaded = b1.button("Przetwórz wgrany CSV", icon=":material/cloud_upload:", width="stretch", key="run_uploaded_btn")
        run_demo = b2.button(
            "Przetwórz data/tickets_demo.csv",
            icon=":material/bolt:",
            type="primary",
            width="stretch",
            key="run_demo_btn",
        )
        load_sample = b3.button(
            "Wczytaj zapisane sample_outputs",
            icon=":material/folder_open:",
            width="stretch",
            key="load_sample_btn",
        )

        if load_sample:
            loaded = _load_sample_demo_results()
            if loaded:
                st.session_state["queue_results"] = loaded
                st.success(f"Wczytano {len(loaded)} wyników z `sample_outputs/demo_results.json`.")
            else:
                st.warning("Brak pliku `sample_outputs/demo_results.json`.")

        source_tickets: list[TicketInput] | None = None
        if run_uploaded:
            if uploaded_file is None:
                st.error("Najpierw wybierz plik CSV.")
            else:
                try:
                    source_tickets = load_tickets_csv(uploaded_file.getvalue())[: int(max_rows)]
                except AppInputError as exc:
                    st.error(str(exc))

        if run_demo:
            try:
                source_tickets = load_tickets_csv(DATA_DIR / "tickets_demo.csv")[: int(max_rows)]
            except AppInputError as exc:
                st.error(str(exc))

        if source_tickets:
            progress = st.progress(0.0, text="Rozpoczynam analizę wsadową Batch REST API...")
            t_batch_start = time.perf_counter()
            try:
                batch_results = _analyze_batch(
                    source_tickets,
                    selected_variant,
                    use_cache,
                    settings,
                    cache,
                    usage_tracker,
                    progress_callback=lambda done, tot: progress.progress(
                        done / tot,
                        text=f"Przetworzono {done}/{tot} zgłoszeń (paczki wielodokumentowe)",
                    ),
                )
                elapsed_s = time.perf_counter() - t_batch_start
                st.session_state["queue_results"] = batch_results
                cache_hits = sum(1 for r in batch_results if r.cache_hit)
                f0_used = sum(r.text_records_used for r in batch_results)
                st.success(
                    f"Przetworzono {len(batch_results)} zgłoszeń w **{elapsed_s:.2f} s** "
                    f"(trafienia cache `cloud_nlp`: **{cache_hits}**, zużyte rekordy F0: **{f0_used}**). "
                    "Przejdź do zakładki «Kolejka, incydenty masowe i eksport».",
                    icon=":material/check_circle:",
                    title="Zakończono przetwarzanie wsadowe",
                )
            except (
                AppInputError,
                AzureConfigurationError,
                AzureAuthError,
                AzureRateLimitError,
                AzureServiceError,
            ) as exc:
                st.error(f"Przerwano analizę wsadową: {exc}", icon=":material/error:")

    with tab_queue:
        st.subheader("Kolejka zgłoszeń, detekcja narastających awarii masowych i eksport")
        flash_msg = st.session_state.pop("queue_flash_msg", None)
        if flash_msg:
            st.success(flash_msg, icon=":material/check_circle:")
        queue: list[TriageResult] = st.session_state["queue_results"]
        if not queue:
            st.info("Kolejka jest pusta. Przetwórz CSV lub wczytaj `sample_outputs/`.")
        else:
            # Panel Poziom A: Automatyczne wykrywanie nowych incydentow masowych w kolejce
            emerging = detect_emerging_incidents(queue, data_dir=DATA_DIR)
            if emerging:
                with st.container(border=True):
                    st.markdown("#### :material/crisis_alert: Wykryto potencjalne nowe awarie masowe (Emerging Major Incidents)")
                    st.caption(
                        "System automatycznie zgrupował powiązane incydenty w kolejce, które nie figurują jeszcze w bazie `known_incidents.json`."
                    )
                    for cand in emerging:
                        c_info, c_btn = st.columns([3.5, 1.5], vertical_alignment="center")
                        with c_info:
                            err_part = f" | Kody błędów: `{', '.join(cand['error_codes'])}`" if cand["error_codes"] else ""
                            st.markdown(
                                f"**`{cand['suggested_incident_id']}` — {cand['system']}** "
                                f"({cand['ticket_count']} zgłoszenia: `{', '.join(cand['ticket_ids'])}` | "
                                f"Działy: {', '.join(cand['departments'])} | Max priorytet: **{cand['max_priority']}**{err_part})"
                            )
                        with c_btn:
                            btn_key = f"reg_inc_{cand['system']}"
                            if st.button(
                                "Zarejestruj w known_incidents.json",
                                icon=":material/add_alert:",
                                width="stretch",
                                key=btn_key,
                            ):
                                entry = register_known_incident(
                                    system=cand["system"],
                                    keywords=cand["keywords"],
                                    status=cand["suggested_status"],
                                    workaround=cand["suggested_workaround"],
                                    incident_id=cand["suggested_incident_id"],
                                    data_dir=DATA_DIR,
                                )
                                st.session_state["queue_results"] = _relink_queue_with_known_incidents(queue)
                                st.session_state["queue_flash_msg"] = (
                                    f"Zarejestrowano incydent `{entry['incident_id']}` ({entry['system']}) "
                                    "i zaktualizowano powiązane zgłoszenia w kolejce (0 zapytań Azure)."
                                )
                                st.rerun()

            with st.expander(":material/content_copy: Detekcja duplikatów i podobnych zgłoszeń (TF-IDF Cosine Similarity)"):
                dup_threshold = st.slider(
                    "Próg podobieństwa kosinusowego dla oznaczenia duplikatu",
                    min_value=0.25,
                    max_value=0.85,
                    value=DEFAULT_DUPLICATE_THRESHOLD,
                    step=0.05,
                    key="dup_threshold_slider",
                    help="Niższy próg (np. 0.30–0.40) pokazuje szersze podobieństwo tematyczne; wyższy (0.45+) wskazuje ścisłe duplikaty tej samej usterki.",
                )
                queue_annotated, dup_pairs = analyze_queue_duplicates(queue, threshold=dup_threshold)
                if dup_pairs:
                    st.dataframe(
                        pd.DataFrame(dup_pairs)[
                            [
                                "primary_ticket_id",
                                "primary_title",
                                "duplicate_ticket_id",
                                "duplicate_title",
                                "similarity_pct",
                                "category",
                                "system_name",
                            ]
                        ],
                        hide_index=True,
                        alt="Tabela wykrytych par potencjalnych duplikatów w kolejce",
                    )
                else:
                    st.caption(
                        f"Brak par przekraczających próg **{dup_threshold:.0%}** w bieżącej kolejce — obniż suwak (np. do `0.30`), aby podejrzeć zgłoszenia pokrewne tematycznie."
                    )

            f1, f2, f3, f4 = st.columns([1.8, 1.6, 1.6, 2.0], vertical_alignment="bottom")
            sel_cats = f1.multiselect("Kategoria", options=list(CATEGORIES), key="filter_cats")
            sel_prios = f2.multiselect("Priorytet", options=list(PRIORITIES), key="filter_prios")
            sel_types = f3.multiselect("Typ ITIL", options=list(TICKET_TYPES), key="filter_types")
            search_q = f4.text_input("Szukaj w treści / encjach", value="", key="filter_search")

            t1, t2, t3, t4, t5 = st.columns([1.3, 1.3, 1.5, 1.4, 1.8])
            only_inc = t1.checkbox("Tylko znane incydenty", value=False, key="filter_only_inc")
            only_pii = t2.checkbox("Tylko z wykrytym PII", value=False, key="filter_only_pii")
            only_review = t3.checkbox("Tylko niska pewność (<65%)", value=False, key="filter_only_review")
            only_dups = t4.checkbox("Tylko duplikaty", value=False, key="filter_only_dups")
            mask_pii_export = t5.checkbox(
                "Maskuj PII w tabeli i eksporcie",
                value=True,
                key="mask_pii_export",
            )

            filtered = filter_results(
                queue_annotated,
                categories=sel_cats or None,
                priorities=sel_prios or None,
                ticket_types=sel_types or None,
                only_known_incidents=only_inc,
                only_pii=only_pii,
                only_needs_review=only_review,
                only_duplicates=only_dups,
                search_query=search_q,
            )

            st.caption(f"Wyświetlono **{len(filtered)}** z **{len(queue_annotated)}** zgłoszeń.")
            export_source = mask_results_pii(filtered) if mask_pii_export else filtered
            df_filtered = results_to_dataframe(export_source, mask_pii=False)

            if df_filtered.empty:
                st.info("Brak zgłoszeń spełniających wybrane kryteria filtrowania.")
            else:
                avg_conf = sum(r.confidence_score for r in filtered) / len(filtered)
                review_cnt = sum(1 for r in filtered if r.needs_human_review)
                dup_cnt = sum(1 for r in filtered if r.duplicate_of)

                m1, m2, m3, m4, m5 = st.columns(5)
                m1.metric("Wyświetlone", len(filtered), border=True)
                m2.metric(
                    "Incydenty / Wnioski",
                    f"{sum(1 for r in filtered if r.ticket_type != 'Wniosek usługowy')} / {sum(1 for r in filtered if r.ticket_type == 'Wniosek usługowy')}",
                    border=True,
                )
                m3.metric("Śr. pewność / Do weryfikacji", f"{avg_conf:.0%} | {review_cnt}", border=True)
                m4.metric("Duplikaty / Incydenty masowe", f"{dup_cnt} / {sum(1 for r in filtered if r.known_incident_match)}", border=True)
                m5.metric(
                    "Krytyczny / Wysoki",
                    sum(1 for r in filtered if r.priority in {"Krytyczny", "Wysoki"}),
                    border=True,
                )

                c_chart1, c_chart2 = st.columns(2)
                with c_chart1:
                    st.markdown("**Rozkład kategorii**")
                    st.bar_chart(
                        df_filtered["category"].value_counts(),
                        alt="Wykres słupkowy liczby zgłoszeń w poszczególnych kategoriach IT",
                    )
                with c_chart2:
                    st.markdown("**Rozkład priorytetów**")
                    st.bar_chart(
                        df_filtered["priority"].value_counts(),
                        alt="Wykres słupkowy liczby zgłoszeń według priorytetu SLA",
                    )

                st.dataframe(
                    df_filtered[
                        [
                            "ticket_id",
                            "department",
                            "ticket_type",
                            "title",
                            "category",
                            "priority",
                            "confidence_score",
                            "needs_human_review",
                            "duplicate_of",
                            "system_name",
                            "error_code",
                            "sla_target_hours",
                            "known_incident_match",
                            "pii_detected",
                        ]
                    ],
                    column_config={
                        "confidence_score": st.column_config.ProgressColumn(
                            "Pewność AI",
                            min_value=0.0,
                            max_value=1.0,
                            format="%.2f",
                        ),
                        "needs_human_review": st.column_config.CheckboxColumn("Weryfikacja L1"),
                        "duplicate_of": st.column_config.TextColumn("Duplikat wobec"),
                    },
                    hide_index=True,
                    alt="Tabela kolejki zgłoszeń IT po klasyfikacji i filtrowaniu",
                )

                exp1, exp2 = st.columns(2)
                exp1.download_button(
                    "Eksportuj przefiltrowane do CSV",
                    icon=":material/download:",
                    data=export_results_csv_bytes(export_source, mask_pii=False, dataframe=df_filtered),
                    file_name="triage_export.csv",
                    mime="text/csv",
                    width="stretch",
                    key="export_csv_btn",
                )
                exp2.download_button(
                    "Eksportuj przefiltrowane do JSON",
                    icon=":material/data_object:",
                    data=export_results_json_bytes(export_source, mask_pii=False),
                    file_name="triage_export.json",
                    mime="application/json",
                    width="stretch",
                    key="export_json_btn",
                )

                chosen_id = st.selectbox(
                    "Podgląd szczegółów zgłoszenia",
                    options=[r.ticket_id for r in filtered],
                    key="queue_detail_id",
                )
                chosen = next((r for r in filtered if r.ticket_id == chosen_id), None)
                if chosen:
                    _render_result_card(chosen)

    with tab_eval:
        st.subheader("Ewaluacja jakości i porównanie wariantów")
        c_ev1, c_ev2 = st.columns(2)
        load_eval_btn = c_ev1.button(
            "Wczytaj raport z sample_outputs/",
            icon=":material/description:",
            width="stretch",
            key="load_eval_btn",
        )
        run_eval_btn = c_ev2.button(
            "Uruchom świeżą ewaluację Batch API (32 rekordy)",
            icon=":material/science:",
            type="primary",
            width="stretch",
            key="run_eval_btn",
        )

        if load_eval_btn or "eval_data" not in st.session_state:
            loaded_eval = _load_sample_eval_comparison()
            if loaded_eval is not None:
                st.session_state["eval_data"] = loaded_eval

        if run_eval_btn:
            try:
                eval_df = load_eval_dataframe(DATA_DIR / "tickets_eval.csv")
                eval_tickets = [
                    TicketInput(
                        ticket_id=str(row["ticket_id"]),
                        title=str(row["title"]),
                        description=str(row["description"]),
                        department=str(row.get("department", "Nieokreślony")),
                    )
                    for _, row in eval_df.iterrows()
                ]
                reports = []
                baseline = LocalHeuristicClassifier(data_dir=DATA_DIR)
                reports.append(
                    evaluate_variant_predictions(
                        eval_df,
                        baseline.analyze_tickets_batch(eval_tickets),
                        "local_baseline",
                    )
                )
                if settings.is_configured:
                    client = AzureLanguageTriageClient(
                        settings,
                        cache=cache,
                        usage_tracker=usage_tracker,
                        data_dir=DATA_DIR,
                    )
                    for v_name in ("azure_language_standard", "azure_language_sla_hybrid"):
                        with st.spinner(f"Ewaluacja wsadowa wariantu `{v_name}`..."):
                            preds = client.analyze_tickets_batch(
                                eval_tickets,
                                variant=v_name,
                                use_cache=use_cache,
                            )
                            reports.append(evaluate_variant_predictions(eval_df, preds, v_name))
                else:
                    st.warning("Brak kluczy Azure w `.env` — uruchomiono wyłącznie lokalny baseline.")
                st.session_state["eval_data"] = {
                    "mode": "azure_language_plus_baseline" if settings.is_configured else "baseline_only",
                    "eval_records": len(eval_tickets),
                    "variants": reports,
                }
            except (
                AppInputError,
                AzureConfigurationError,
                AzureAuthError,
                AzureRateLimitError,
                AzureServiceError,
            ) as exc:
                st.error(f"Błąd podczas ewaluacji: {exc}")

        eval_data = st.session_state.get("eval_data")
        if not eval_data or not eval_data.get("variants"):
            st.info("Brak danych ewaluacyjnych. Uruchom `scripts/run_evaluation.py` lub kliknij przycisk powyżej.")
        else:
            st.caption(
                f"Tryb raportu: `{eval_data.get('mode')}` | Rekordów testowych: **{eval_data.get('eval_records')}**"
            )
            summary_rows = []
            for v in eval_data["variants"]:
                summary_rows.append(
                    {
                        "Wariant": v["variant"],
                        "Kategoria Acc": f"{v['category_accuracy']:.2%}",
                        "Kategoria Macro-F1": v["category_macro_f1"],
                        "Priorytet Acc": f"{v['priority_accuracy']:.2%}",
                        "Priorytet Macro-F1": v["priority_macro_f1"],
                        "NER System F1": v["entity_metrics"]["system_name"]["f1"],
                        "NER Kod błędu F1": v["entity_metrics"]["error_code"]["f1"],
                        "NER Urządzenie F1": v["entity_metrics"]["device"]["f1"],
                        "Śr. pewność": f"{v.get('avg_confidence_score', 0.0):.0%}" if "avg_confidence_score" in v else "-",
                        "Śr. czas [ms]": v["avg_latency_ms"],
                        "Rekordy Azure F0": v.get("total_text_records", 0),
                        "Trafienia cache": v.get("cache_hits", 0),
                        "Błędy": v["error_count"],
                    }
                )
            st.dataframe(
                pd.DataFrame(summary_rows),
                hide_index=True,
                alt="Tabela porównawcza jakości, opóźnienia i zużycia rekordów F0 dla badanych wariantów",
            )

            variant_names = [v["variant"] for v in eval_data["variants"]]
            chosen_var = st.selectbox(
                "Szczegóły wariantu",
                options=variant_names,
                index=len(variant_names) - 1,
                key="eval_variant_select",
            )
            chosen_report = next(v for v in eval_data["variants"] if v["variant"] == chosen_var)

            cm1, cm2 = st.columns(2)
            with cm1:
                fig_cat = _plot_confusion_matrix(
                    chosen_report["category_confusion_matrix"],
                    chosen_report["category_labels"],
                    f"Macierz pomyłek — Kategoria ({chosen_var})",
                )
                st.pyplot(fig_cat, clear_figure=True, alt=f"Macierz pomyłek kategorii dla {chosen_var}")
                plt.close(fig_cat)
            with cm2:
                fig_prio = _plot_confusion_matrix(
                    chosen_report["priority_confusion_matrix"],
                    chosen_report["priority_labels"],
                    f"Macierz pomyłek — Priorytet ({chosen_var})",
                )
                st.pyplot(fig_prio, clear_figure=True, alt=f"Macierz pomyłek priorytetów dla {chosen_var}")
                plt.close(fig_prio)

            st.markdown("**Przypadki błędne (kategoria lub priorytet):**")
            if chosen_report["errors"]:
                st.dataframe(
                    pd.DataFrame(chosen_report["errors"]),
                    hide_index=True,
                    alt="Lista błędnie sklasyfikowanych przypadków testowych",
                )
            else:
                st.success(
                    "Wszystkie 32 przypadki testowe zostały sklasyfikowane bezbłędnie (100% Kategoria i 100% Priorytet).",
                    icon=":material/verified:",
                    title="Brak błędów na zbiorze ewaluacyjnym",
                )

            with st.expander("Wszystkie przypadki testowe (tabela 32 rekordów)"):
                st.dataframe(
                    pd.DataFrame(chosen_report["cases"]),
                    hide_index=True,
                    alt="Pełna tabela wszystkich 32 przypadków ze zbioru ewaluacyjnego",
                )

    # Wypelnienie metryk paska bocznego PO wykonaniu zakladek (natychmiastowa aktualizacja po kliknieciu Analizuj)
    with sidebar_metrics_slot:
        final_queue: list[TriageResult] = st.session_state["queue_results"]
        st.metric("Zgłoszeń w kolejce", len(final_queue))

        usage_summary = usage_tracker.get_monthly_summary(endpoint=settings.endpoint)
        used_f0 = usage_summary["text_records_used"]
        limit_f0 = usage_summary["monthly_limit"]
        st.metric(
            f"Zużycie Azure F0 ({usage_summary['month']})",
            f"{used_f0} / {limit_f0} rek.",
            help="Trwały licznik rekordów tekstowych faktycznie wysłanych do Azure AI Language w bieżącym miesiącu rozliczeniowym (przetrwa odświeżenie F5 i restart aplikacji).",
        )
        st.progress(
            usage_summary["usage_ratio"],
            text=f"Pozostało: {usage_summary['remaining_records']} rek. | Zapytania HTTP: {usage_summary['http_requests']}",
        )
        if usage_summary["usage_ratio"] >= 0.80:
            st.warning(
                "Wykorzystano ponad 80% darmowego limitu miesięcznego Azure AI Language F0.",
                icon=":material/warning:",
            )
        with st.expander("Szczegóły licznika F0"):
            if usage_summary["by_task"]:
                st.json(usage_summary["by_task"])
            else:
                st.caption("Brak zarejestrowanych wywołań chmurowych w tym miesiącu dla bieżącego zasobu.")
            st.button(
                "Wyzeruj lokalny licznik F0",
                icon=":material/restart_alt:",
                width="stretch",
                key="reset_f0_usage_btn",
                on_click=usage_tracker.reset_monthly_usage,
                kwargs={"endpoint": settings.endpoint},
            )


if __name__ == "__main__":
    main()
