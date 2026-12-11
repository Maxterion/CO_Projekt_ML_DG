"""Testy integracyjne UI Streamlit (st.testing.v1.AppTest) w trybie headless."""

from __future__ import annotations

from streamlit.testing.v1 import AppTest

from src.config import PROJECT_ROOT

APP_PATH = PROJECT_ROOT / "app.py"


def test_streamlit_app_loads_and_renders_tabs_without_errors() -> None:
    at = AppTest.from_file(APP_PATH).run(timeout=15)
    assert not at.exception
    assert len(at.tabs) == 4


def test_streamlit_single_ticket_local_baseline_with_pii_preset() -> None:
    at = AppTest.from_file(APP_PATH).run(timeout=15)
    at.selectbox(key="selected_variant").select("local_baseline").run(timeout=15)
    at.selectbox(key="preset_selector").select("Zgłoszenie z danymi wrażliwymi RODO/PII (Redakcja PII)").run(timeout=15)
    at.button(key="load_preset_btn").click().run(timeout=15)
    assert "92051412345" in at.text_area(key="single_description").value

    # Wyslij formularz pojedynczego zgloszenia w trybie lokalnego baseline'u (0 wywolan zewnetrznych)
    at.button(key="single_submit_btn").click().run(timeout=15)
    assert not at.exception
    last_res = at.session_state["last_single_result"]
    assert last_res.pii_detected is True
    assert "[PESEL]" in last_res.redacted_text
    assert "[HASŁO_UKRYTE]" in last_res.redacted_text


def test_streamlit_batch_demo_queue_filters_and_eval_view() -> None:
    at = AppTest.from_file(APP_PATH).run(timeout=15)
    at.selectbox(key="selected_variant").select("local_baseline").run(timeout=15)

    # Przetwarzanie wsadowe demo w trybie local_baseline (0 zapytan do chmury)
    at.button(key="run_demo_btn").click().run(timeout=15)
    assert not at.exception
    assert len(at.session_state["queue_results"]) == 60

    # Filtrowanie kolejki po typie ITIL oraz pustym dopasowaniu (brak wyjatkow przy pustym DataFrame)
    at.multiselect(key="filter_types").select("Wniosek usługowy").run(timeout=15)
    assert not at.exception

    at.text_input(key="filter_search").set_value("FRAZA_KTORA_NIE_ISTNIEJE_XYZ_999").run(timeout=15)
    assert not at.exception

    # Przelaczanie wariantu w zakladce ewaluacji
    at.selectbox(key="eval_variant_select").select("local_baseline").run(timeout=15)
    assert not at.exception


def test_streamlit_ambiguous_preset_triggers_low_confidence_review() -> None:
    at = AppTest.from_file(APP_PATH).run(timeout=15)
    at.selectbox(key="selected_variant").select("local_baseline").run(timeout=15)
    at.selectbox(key="preset_selector").select("Zgłoszenie niejednoznaczne (Niska pewność / Weryfikacja L1)").run(timeout=15)
    at.button(key="load_preset_btn").click().run(timeout=15)
    at.button(key="single_submit_btn").click().run(timeout=15)
    assert not at.exception
    last_res = at.session_state["last_single_result"]
    assert last_res.needs_human_review is True
    assert last_res.confidence_score < 0.65


