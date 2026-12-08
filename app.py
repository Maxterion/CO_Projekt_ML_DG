"""Interfejs Streamlit aplikacji IT Helpdesk Triage (Azure AI Language)."""

from __future__ import annotations

import json
import time

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from src.azure_language_client import AzureLanguageTriageClient
from src.baseline import LocalHeuristicClassifier
from src.config import DATA_DIR, DEFAULT_CACHE_PATH, SAMPLE_OUTPUTS_DIR, load_settings
from src.data_loader import (
    export_results_csv_bytes,
    export_results_json_bytes,
    filter_results,
    load_eval_dataframe,
    load_tickets_csv,
    results_to_dataframe,
)
from src.metrics import evaluate_variant_predictions
from src.models import (
    CATEGORIES,
    PRIORITIES,
    AppInputError,
    AzureAuthError,
    AzureConfigurationError,
    AzureRateLimitError,
    AzureServiceError,
    ExtractedEntities,
    TicketInput,
    ToolCallRecord,
    TriageResult,
)
from src.retry_cache import ResponseCache

st.set_page_config(
    page_title="IT Helpdesk Triage — Azure AI Language",
    page_icon="🛠️",
    layout="wide",
)


def _deserialize_results(raw_list: list[dict]) -> list[TriageResult]:
    results: list[TriageResult] = []
    for item in raw_list:
        raw_ent = item.get("entities") or {}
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
            for tc in item.get("tool_calls", [])
        ]
        results.append(
            TriageResult(
                ticket_id=str(item.get("ticket_id", "")),
                title=str(item.get("title", "")),
                department=str(item.get("department", "Nieokreślony")),
                variant=str(item.get("variant", "local_baseline")),
                category=str(item.get("category", "Oprogramowanie")),
                priority=str(item.get("priority", "Średni")),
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
                known_incident_match=bool(item.get("known_incident_match", False)),
                sla_target_hours=item.get("sla_target_hours"),
                escalation_team=str(item.get("escalation_team", "")),
                tool_calls=tcs,
                latency_ms=float(item.get("latency_ms", 0.0)),
                text_records_used=int(item.get("text_records_used", 0)),
                prompt_tokens=int(item.get("prompt_tokens", 0)),
                completion_tokens=int(item.get("completion_tokens", 0)),
                estimated_cost_usd=float(item.get("estimated_cost_usd", 0.0)),
                cache_hit=bool(item.get("cache_hit", False)),
                model_name=str(item.get("model_name", "")),
            )
        )
    return results


def _load_sample_demo_results() -> list[TriageResult]:
    sample_file = SAMPLE_OUTPUTS_DIR / "demo_results.json"
    if not sample_file.exists():
        return []
    raw = json.loads(sample_file.read_text(encoding="utf-8"))
    return _deserialize_results(raw)


def _load_sample_eval_comparison() -> dict | None:
    sample_file = SAMPLE_OUTPUTS_DIR / "eval_comparison.json"
    if not sample_file.exists():
        return None
    return json.loads(sample_file.read_text(encoding="utf-8"))


def _analyze_one(
    ticket: TicketInput,
    variant: str,
    use_cache: bool,
    settings,
    cache: ResponseCache,
) -> TriageResult:
    if variant == "local_baseline":
        return LocalHeuristicClassifier(data_dir=DATA_DIR).analyze_ticket(ticket)
    client = AzureLanguageTriageClient(settings, cache=cache, data_dir=DATA_DIR)
    return client.analyze_ticket(ticket, variant=variant, use_cache=use_cache)


def _render_result_card(res: TriageResult) -> None:
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Kategoria", res.category)
    col2.metric("Priorytet", res.priority)
    col3.metric("SLA / Zespół", f"{res.sla_target_hours or '-'} h | {res.escalation_team or '-'}")
    col4.metric("Czas / Rekordy F0", f"{res.latency_ms:.0f} ms | {res.text_records_used} rek.")

    if res.known_incident_match:
        st.warning(
            "⚠️ Wykryto powiązanie z aktywnym incydentem masowym w bazie `known_incidents.json`."
        )
    if res.pii_detected:
        st.warning(
            "🔒 Azure PII Detection wykryło potencjalne dane wrażliwe (PII) w treści zgłoszenia."
        )

    st.caption(
        f"Wariant: `{res.variant}` | Usługa: `{res.model_name}` | "
        f"Sentyment Azure: `{res.azure_sentiment or '-'}` | "
        f"Cache: {'TAK' if res.cache_hit else 'NIE'}"
    )

    e_col1, e_col2 = st.columns(2)
    with e_col1:
        st.markdown("**Wyodrębnione pola i sygnały Azure AI Language:**")
        st.json(
            {
                "pola_zgloszenia": res.entities.to_dict(),
                "azure_sentyment": res.azure_sentiment,
                "azure_pewnosc_sentymentu": res.azure_sentiment_scores,
                "azure_frazy_kluczowe": res.azure_key_phrases,
            }
        )
    with e_col2:
        st.markdown("**Podsumowanie i rekomendacja:**")
        st.write(f"**Podsumowanie:** {res.summary}")
        st.write(f"**Akcja dla technika:** {res.suggested_action}")
        if res.confidence_note:
            st.caption(f"Uwaga: {res.confidence_note}")
        if res.azure_entities:
            with st.expander(f"Surowe encje Azure NER ({len(res.azure_entities)})"):
                st.json(res.azure_entities)

    st.markdown("**Szkic odpowiedzi do użytkownika:**")
    st.info(res.draft_reply or "Brak szkicu odpowiedzi.")

    if res.tool_calls:
        with st.expander(f"Ślad potoku przetwarzania ({len(res.tool_calls)} kroki)"):
            for idx, tc in enumerate(res.tool_calls, start=1):
                st.write(f"**{idx}. `{tc.tool_name}`**")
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

    if "queue_results" not in st.session_state:
        st.session_state["queue_results"] = _load_sample_demo_results()

    st.title("🛠️ Inteligentny Triage Zgłoszeń Helpdesk IT")
    st.caption(
        "Analiza sentymentu, fraz kluczowych, NER i PII w języku polskim (`pl`) za pomocą "
        "**Azure AI Language (wariant F0)** z polityką SLA i detekcją znanych incydentów."
    )

    with st.sidebar:
        st.header("⚙️ Konfiguracja Azure")
        if settings.is_configured:
            st.success(f"Azure AI Language gotowe (`{settings.region}`, F0)")
        else:
            st.warning(
                "Brak kluczy Azure w `.env`. Dostępny lokalny baseline oraz podgląd "
                "zapisanych wyników (`sample_outputs/`)."
            )

        selected_variant = st.selectbox(
            "Wariant analizy",
            options=["azure_language_sla_hybrid", "azure_language_standard", "local_baseline"],
            format_func=lambda v: {
                "azure_language_sla_hybrid": "Azure Language: Hybryda SLA + negacje pl-PL",
                "azure_language_standard": "Azure Language: Standard (frazy + sentyment)",
                "local_baseline": "Lokalny baseline (heurystyka)",
            }[v],
        )
        use_cache = st.checkbox("Użyj lokalnego cache odpowiedzi", value=settings.enable_cache)
        st.caption(f"Wpisy w cache: **{len(cache)}**")
        if st.button("Wyczyść cache", use_container_width=True):
            cache.clear()
            st.success("Cache został wyczyszczony.")

        st.divider()
        current_queue: list[TriageResult] = st.session_state["queue_results"]
        total_records = sum(r.text_records_used for r in current_queue)
        st.metric("Zgłoszeń w kolejce", len(current_queue))
        st.metric("Zużyte rekordy Azure F0 (kolejka)", f"{total_records} / 5000 mies.")

    tab_single, tab_batch, tab_queue, tab_eval = st.tabs(
        [
            "1️⃣ Pojedyncze zgłoszenie",
            "2️⃣ Przetwarzanie wsadowe (CSV)",
            "3️⃣ Kolejka, filtry i eksport",
            "4️⃣ Ewaluacja i porównanie",
        ]
    )

    with tab_single:
        st.subheader("Analiza pojedynczego zgłoszenia IT")
        with st.form("single_ticket_form"):
            c1, c2 = st.columns([1, 2])
            ticket_id = c1.text_input("ID zgłoszenia", value="LIVE-001")
            department = c2.text_input("Dział", value="Księgowość")
            title = st.text_input(
                "Tytuł zgłoszenia",
                value="Błąd 503 w Comarch ERP Optima dla całego działu",
            )
            description = st.text_area(
                "Opis zgłoszenia (po polsku)",
                height=130,
                value=(
                    "Od godziny 9:00 cały zespół księgowości (12 osób) nie może otworzyć "
                    "Comarch ERP Optima i otrzymuje komunikat HTTP 503 Service Unavailable."
                ),
            )
            submitted = st.form_submit_button("Analizuj zgłoszenie", type="primary")

        if submitted:
            ticket = TicketInput(
                ticket_id=ticket_id.strip() or "LIVE-001",
                title=title,
                description=description,
                department=department.strip() or "Nieokreślony",
            )
            try:
                with st.spinner("Trwa analiza w Azure AI Language..."):
                    result = _analyze_one(ticket, selected_variant, use_cache, settings, cache)
                st.session_state["last_single_result"] = result
            except (
                AppInputError,
                AzureConfigurationError,
                AzureAuthError,
                AzureRateLimitError,
                AzureServiceError,
            ) as exc:
                st.error(f"Nie udało się przeanalizować zgłoszenia: {exc}")

        if "last_single_result" in st.session_state:
            _render_result_card(st.session_state["last_single_result"])

    with tab_batch:
        st.subheader("Przetwarzanie wsadowe z pliku CSV")
        st.write(
            "Wgraj plik CSV z kolumnami `ticket_id, title, description` (opcjonalnie `department`) "
            "lub przetestuj cały zbiór demonstracyjny `data/tickets_demo.csv` (60 zgłoszeń)."
        )

        col_up, col_demo = st.columns(2)
        uploaded_file = col_up.file_uploader("Wybierz plik CSV", type=["csv"])
        max_rows = col_demo.number_input(
            "Limit rekordów do przetworzenia w jednym przebiegu",
            min_value=1,
            max_value=200,
            value=60,
            help="Pozwala kontrolować zużycie limitu F0 podczas testów.",
        )

        b1, b2, b3 = st.columns(3)
        run_uploaded = b1.button("Przetwórz wgrany CSV", use_container_width=True)
        run_demo = b2.button("Przetwórz data/tickets_demo.csv", type="primary", use_container_width=True)
        load_sample = b3.button("Wczytaj zapisane sample_outputs", use_container_width=True)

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
            batch_results: list[TriageResult] = []
            progress = st.progress(0, text="Rozpoczynam analizę wsadową...")
            failed = False
            for idx, ticket in enumerate(source_tickets):
                try:
                    res = _analyze_one(ticket, selected_variant, use_cache, settings, cache)
                    batch_results.append(res)
                    if selected_variant != "local_baseline" and not res.cache_hit:
                        time.sleep(0.25)
                except (
                    AppInputError,
                    AzureConfigurationError,
                    AzureAuthError,
                    AzureRateLimitError,
                    AzureServiceError,
                ) as exc:
                    st.error(f"Przerwano na zgłoszeniu `{ticket.ticket_id}`: {exc}")
                    failed = True
                    break
                progress.progress((idx + 1) / len(source_tickets), text=f"Przetworzono {idx + 1}/{len(source_tickets)}")

            if batch_results and not failed:
                st.session_state["queue_results"] = batch_results
                st.success(
                    f"Zakończono analizę {len(batch_results)} zgłoszeń! "
                    "Przejdź do zakładki «Kolejka, filtry i eksport»."
                )

    with tab_queue:
        st.subheader("Kolejka zgłoszeń, statystyki i eksport")
        queue: list[TriageResult] = st.session_state["queue_results"]
        if not queue:
            st.info("Kolejka jest pusta. Przetwórz CSV lub wczytaj `sample_outputs/`.")
        else:
            f1, f2, f3, f4 = st.columns([2, 2, 1.5, 2], vertical_alignment="bottom")
            sel_cats = f1.multiselect("Kategoria", options=list(CATEGORIES))
            sel_prios = f2.multiselect("Priorytet", options=list(PRIORITIES))
            only_inc = f3.checkbox("Tylko znane incydenty", value=False)
            search_q = f4.text_input("Szukaj w treści / encjach", value="")

            filtered = filter_results(
                queue,
                categories=sel_cats or None,
                priorities=sel_prios or None,
                only_known_incidents=only_inc,
                search_query=search_q,
            )

            st.caption(f"Wyświetlono **{len(filtered)}** z **{len(queue)}** zgłoszeń.")
            df_filtered = results_to_dataframe(filtered)

            if df_filtered.empty:
                st.info("Brak zgłoszeń spełniających wybrane kryteria filtrowania.")
            else:
                m1, m2, m3 = st.columns(3)
                m1.metric("Wyświetlone zgłoszenia", len(filtered))
                m2.metric("Znane incydenty", sum(1 for r in filtered if r.known_incident_match))
                m3.metric(
                    "Krytyczny / Wysoki",
                    sum(1 for r in filtered if r.priority in {"Krytyczny", "Wysoki"}),
                )

                c_chart1, c_chart2 = st.columns(2)
                with c_chart1:
                    st.markdown("**Rozkład kategorii**")
                    st.bar_chart(df_filtered["category"].value_counts())
                with c_chart2:
                    st.markdown("**Rozkład priorytetów**")
                    st.bar_chart(df_filtered["priority"].value_counts())

                st.dataframe(
                    df_filtered[
                        [
                            "ticket_id",
                            "department",
                            "title",
                            "category",
                            "priority",
                            "azure_sentiment",
                            "system_name",
                            "error_code",
                            "sla_target_hours",
                            "known_incident_match",
                            "latency_ms",
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True,
                )

                exp1, exp2 = st.columns(2)
                exp1.download_button(
                    "⬇️ Eksportuj przefiltrowane do CSV",
                    data=export_results_csv_bytes(filtered),
                    file_name="triage_export.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
                exp2.download_button(
                    "⬇️ Eksportuj przefiltrowane do JSON",
                    data=export_results_json_bytes(filtered),
                    file_name="triage_export.json",
                    mime="application/json",
                    use_container_width=True,
                )

                chosen_id = st.selectbox(
                    "Podgląd szczegółów zgłoszenia",
                    options=[r.ticket_id for r in filtered],
                )
                chosen = next((r for r in filtered if r.ticket_id == chosen_id), None)
                if chosen:
                    _render_result_card(chosen)

    with tab_eval:
        st.subheader("Ewaluacja jakości i porównanie wariantów")
        c_ev1, c_ev2 = st.columns(2)
        load_eval_btn = c_ev1.button("Wczytaj raport z sample_outputs/", use_container_width=True)
        run_eval_btn = c_ev2.button("Uruchom świeżą ewaluację na tickets_eval.csv (32 rekordy)", type="primary", use_container_width=True)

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
                        [baseline.analyze_ticket(t) for t in eval_tickets],
                        "local_baseline",
                    )
                )
                if settings.is_configured:
                    client = AzureLanguageTriageClient(settings, cache=cache, data_dir=DATA_DIR)
                    for v_name in ("azure_language_standard", "azure_language_sla_hybrid"):
                        with st.spinner(f"Ewaluacja wariantu `{v_name}`..."):
                            preds = []
                            for t in eval_tickets:
                                res = client.analyze_ticket(t, variant=v_name, use_cache=use_cache)
                                preds.append(res)
                                if not res.cache_hit:
                                    time.sleep(0.25)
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
        if not eval_data:
            st.info("Brak danych ewaluacyjnych. Uruchom `scripts/run_evaluation.py` lub kliknij przycisk powyżej.")
        else:
            st.caption(f"Tryb raportu: `{eval_data.get('mode')}` | Rekordów testowych: **{eval_data.get('eval_records')}**")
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
                        "Śr. czas [ms]": v["avg_latency_ms"],
                        "Rekordy Azure F0": v.get("total_text_records", 0),
                        "Błędy": v["error_count"],
                    }
                )
            st.dataframe(pd.DataFrame(summary_rows), use_container_width=True, hide_index=True)

            variant_names = [v["variant"] for v in eval_data["variants"]]
            chosen_var = st.selectbox("Szczegóły wariantu", options=variant_names, index=len(variant_names) - 1)
            chosen_report = next(v for v in eval_data["variants"] if v["variant"] == chosen_var)

            cm1, cm2 = st.columns(2)
            with cm1:
                st.pyplot(
                    _plot_confusion_matrix(
                        chosen_report["category_confusion_matrix"],
                        chosen_report["category_labels"],
                        f"Macierz pomyłek — Kategoria ({chosen_var})",
                    )
                )
            with cm2:
                st.pyplot(
                    _plot_confusion_matrix(
                        chosen_report["priority_confusion_matrix"],
                        chosen_report["priority_labels"],
                        f"Macierz pomyłek — Priorytet ({chosen_var})",
                    )
                )

            st.markdown("**Przypadki błędne (kategoria lub priorytet):**")
            if chosen_report["errors"]:
                st.dataframe(pd.DataFrame(chosen_report["errors"]), use_container_width=True, hide_index=True)
            else:
                st.success("Brak błędów na zbiorze testowym dla tego wariantu!")

            with st.expander("Wszystkie przypadki testowe (tabela 32 rekordów)"):
                st.dataframe(pd.DataFrame(chosen_report["cases"]), use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
