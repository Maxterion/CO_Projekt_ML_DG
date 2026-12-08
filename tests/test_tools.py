"""Testy jednostkowe narzedzi SLA, znanych incydentow i pakowania ZIP."""

from __future__ import annotations

import zipfile
from pathlib import Path

from scripts.package_zip import build_submission_zip
from src.config import DATA_DIR
from src.tools import check_known_incidents, execute_tool_call, lookup_sla_policy


def test_lookup_sla_policy_scopes() -> None:
    single = lookup_sla_policy("Sprzęt", "pojedynczy_uzytkownik", data_dir=DATA_DIR)
    assert single["sla_target_hours"] == 24
    assert single["recommended_priority"] == "Niski"

    dept = lookup_sla_policy("Awaria krytyczna", "dzial_lub_zespol", data_dir=DATA_DIR)
    assert dept["sla_target_hours"] == 1
    assert dept["recommended_priority"] == "Krytyczny"


def test_check_known_incidents_matches_and_misses() -> None:
    hit = check_known_incidents("Comarch ERP Optima", data_dir=DATA_DIR)
    assert hit["matched"] is True
    assert hit["incidents"][0]["incident_id"] == "MI-2026-042"

    miss = check_known_incidents("NieistniejacySystemXYZ", data_dir=DATA_DIR)
    assert miss["matched"] is False
    assert miss["incidents"] == []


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
