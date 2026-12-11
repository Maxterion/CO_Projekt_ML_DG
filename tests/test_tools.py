"""Testy jednostkowe narzedzi SLA (ITIL 2D), znanych incydentow, detekcji klastrow awarii i pakowania ZIP."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from scripts.package_zip import build_submission_zip
from src.config import DATA_DIR
from src.models import ExtractedEntities, TriageResult
from src.tools import (
    check_known_incidents,
    detect_emerging_incidents,
    execute_tool_call,
    lookup_sla_policy,
    register_known_incident,
)


def test_lookup_sla_policy_scopes_and_itil_types() -> None:
    single = lookup_sla_policy("Sprzęt", "pojedynczy_uzytkownik", data_dir=DATA_DIR)
    assert single["sla_target_hours"] == 24
    assert single["recommended_priority"] == "Niski"

    dept = lookup_sla_policy("Awaria krytyczna", "dzial_lub_zespol", data_dir=DATA_DIR)
    assert dept["sla_target_hours"] == 1
    assert dept["recommended_priority"] == "Krytyczny"

    sr = lookup_sla_policy("Dostępy i konta", "pojedynczy_uzytkownik", data_dir=DATA_DIR, ticket_type="Wniosek usługowy")
    assert sr["recommended_priority"] == "Niski"
    assert sr["sla_target_hours"] == 24


def test_check_known_incidents_matches_and_avoids_broad_suite_false_positive() -> None:
    hit = check_known_incidents("Comarch ERP Optima", data_dir=DATA_DIR)
    assert hit["matched"] is True
    assert hit["incidents"][0]["incident_id"] == "MI-2026-042"

    # Ogolny pakiet Microsoft 365 przy problemie z Excelem nie powinien wyzwalac awarii Exchange
    broad_m365 = check_known_incidents("Microsoft 365", data_dir=DATA_DIR, context_text="excel zamyka sie przy makrach vba")
    assert broad_m365["matched"] is False

    # Wniosek uslugowy nie powinien byc oznaczany jako skutek awarii masowej
    sr_vpn = check_known_incidents("Cisco AnyConnect", data_dir=DATA_DIR, ticket_type="Wniosek usługowy")
    assert sr_vpn["matched"] is False

    miss = check_known_incidents("NieistniejacySystemXYZ", data_dir=DATA_DIR)
    assert miss["matched"] is False
    assert miss["incidents"] == []


def test_detect_emerging_incidents_and_register(tmp_path: Path) -> None:
    (tmp_path / "known_incidents.json").write_text("[]", encoding="utf-8")
    items = [
        TriageResult(
            ticket_id="INC-101",
            title="Brak Wi-Fi na hali",
            department="Produkcja",
            variant="azure_language_sla_hybrid",
            category="Sieć i VPN",
            priority="Wysoki",
            ticket_type="Incydent",
            entities=ExtractedEntities(system_name="Wi-Fi", affected_scope="dzial_lub_zespol"),
            summary="Brak Wi-Fi",
            suggested_action="Sprawdź AP",
            draft_reply="Pracujemy.",
            azure_key_phrases=["sieć Wi-Fi", "hala produkcyjna"],
        ),
        TriageResult(
            ticket_id="INC-102",
            title="Rozłącza Wi-Fi w sali konferencyjnej",
            department="Administracja",
            variant="azure_language_sla_hybrid",
            category="Sieć i VPN",
            priority="Średni",
            ticket_type="Incydent",
            entities=ExtractedEntities(system_name="Wi-Fi"),
            summary="Brak IP z Wi-Fi",
            suggested_action="Sprawdź DHCP",
            draft_reply="Pracujemy.",
            azure_key_phrases=["sieć Wi-Fi", "brak adresu IP"],
        ),
    ]
    emerging = detect_emerging_incidents(items, data_dir=tmp_path)
    assert len(emerging) == 1
    assert emerging[0]["system"] == "Wi-Fi"
    assert emerging[0]["ticket_count"] == 2

    saved = register_known_incident(
        system=emerging[0]["system"],
        keywords=emerging[0]["keywords"],
        status=emerging[0]["suggested_status"],
        workaround=emerging[0]["suggested_workaround"],
        incident_id=emerging[0]["suggested_incident_id"],
        data_dir=tmp_path,
    )
    assert saved["system"] == "Wi-Fi"
    persisted = json.loads((tmp_path / "known_incidents.json").read_text(encoding="utf-8"))
    assert len(persisted) == 1


def test_error_code_only_emerging_incident_relinks_and_disappears(tmp_path: Path) -> None:
    from app import _relink_queue_with_known_incidents

    (tmp_path / "known_incidents.json").write_text("[]", encoding="utf-8")
    (tmp_path / "sla_policies.json").write_text(
        (DATA_DIR / "sla_policies.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    items = [
        TriageResult(
            ticket_id=f"INC-ERR-{i}",
            title="Aplikacja nie uruchamia się",
            department=f"Dział-{i}",
            variant="azure_language_sla_hybrid",
            category="Oprogramowanie",
            priority="Średni",
            ticket_type="Incydent",
            entities=ExtractedEntities(system_name="", error_code="0x80070005"),
            summary="Błąd przy starcie",
            suggested_action="Sprawdź uprawnienia",
            draft_reply="Pracujemy.",
        )
        for i in range(3)
    ]
    emerging = detect_emerging_incidents(items, data_dir=tmp_path)
    assert len(emerging) == 1
    assert emerging[0]["system"] == "Błąd 0x80070005"

    register_known_incident(
        system=emerging[0]["system"],
        keywords=emerging[0]["keywords"],
        status=emerging[0]["suggested_status"],
        workaround=emerging[0]["suggested_workaround"],
        incident_id=emerging[0]["suggested_incident_id"],
        data_dir=tmp_path,
    )
    relinked = _relink_queue_with_known_incidents(items, data_dir=tmp_path)
    assert all(r.known_incident_match is True for r in relinked)
    assert detect_emerging_incidents(relinked, data_dir=tmp_path) == []


def test_execute_tool_call_handles_unknown_and_bad_json() -> None:
    bad_json = execute_tool_call("lookup_sla_policy", "{niepoprawny", data_dir=DATA_DIR)
    assert "error" in bad_json

    unknown = execute_tool_call("nieznane_narzedzie", {}, data_dir=DATA_DIR)
    assert "error" in unknown


def test_package_zip_excludes_secrets_and_venv(tmp_path: Path, monkeypatch) -> None:
    import scripts.package_zip as pkg

    fake_root = tmp_path / "CO_Projekt"
    fake_root.mkdir()
    (fake_root / "app.py").write_text("print('ok')", encoding="utf-8")
    (fake_root / ".env").write_text("AZURE_LANGUAGE_KEY=secret", encoding="utf-8")
    (fake_root / ".venv").mkdir()
    (fake_root / ".venv" / "lib.py").write_text("x=1", encoding="utf-8")
    (fake_root / ".cache").mkdir()
    (fake_root / ".cache" / "c.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(pkg, "PROJECT_ROOT", fake_root)
    out_zip = build_submission_zip("test_out.zip")
    with zipfile.ZipFile(out_zip) as zf:
        names = zf.namelist()
    assert names == ["CO_Projekt/app.py"]
