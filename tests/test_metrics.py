"""Testy jednostkowe obliczania miar jakosci i statystyk F0."""

from __future__ import annotations

import pandas as pd

from src.config import AzureLanguageSettings
from src.metrics import compute_entity_field_metrics, evaluate_variant_predictions
from src.models import ExtractedEntities, TriageResult


def test_compute_entity_field_metrics_partial_and_exact() -> None:
    expected = ["Comarch ERP Optima", "Outlook", "", "VPN"]
    predicted = ["Comarch ERP", "Microsoft Outlook", "Excel", ""]
    metrics = compute_entity_field_metrics(expected, predicted)
    assert metrics["tp"] == 2
    assert metrics["fp"] == 1
    assert metrics["fn"] == 1
    assert metrics["precision"] == round(2 / 3, 4)
    assert metrics["recall"] == round(2 / 3, 4)


def test_evaluate_variant_predictions_and_records() -> None:
    eval_df = pd.DataFrame(
        [
            {
                "ticket_id": "E-1",
                "title": "Brak VPN",
                "expected_category": "Sieć i VPN",
                "expected_priority": "Wysoki",
                "expected_system": "Cisco AnyConnect",
                "expected_error_code": "ERR_TIMEOUT",
                "expected_device": "",
            },
            {
                "ticket_id": "E-2",
                "title": "Pęknięty ekran",
                "expected_category": "Sprzęt",
                "expected_priority": "Wysoki",
                "expected_system": "",
                "expected_error_code": "",
                "expected_device": "laptop Dell",
            },
        ]
    )
    preds = [
        TriageResult(
            ticket_id="E-1",
            title="Brak VPN",
            department="IT",
            variant="azure_language_sla_hybrid",
            category="Sieć i VPN",
            priority="Wysoki",
            entities=ExtractedEntities(system_name="Cisco AnyConnect", error_code="ERR_TIMEOUT"),
            summary="OK",
            suggested_action="OK",
            draft_reply="OK",
            latency_ms=300.0,
            text_records_used=4,
            estimated_cost_usd=0.0,
        ),
        TriageResult(
            ticket_id="E-2",
            title="Pęknięty ekran",
            department="IT",
            variant="azure_language_sla_hybrid",
            category="Sprzęt",
            priority="Średni",
            entities=ExtractedEntities(device="laptop Dell"),
            summary="OK",
            suggested_action="OK",
            draft_reply="OK",
            latency_ms=200.0,
            text_records_used=4,
            estimated_cost_usd=0.0,
        ),
    ]

    report = evaluate_variant_predictions(eval_df, preds, "azure_language_sla_hybrid")
    assert report["category_accuracy"] == 1.0
    assert report["priority_accuracy"] == 0.5
    assert report["error_count"] == 1
    assert report["avg_latency_ms"] == 250.0
    assert report["total_text_records"] == 8
    assert report["total_cost_usd"] == 0.0


def test_settings_f0_cost_is_zero() -> None:
    settings = AzureLanguageSettings(
        endpoint="https://co-nlp-labx.cognitiveservices.azure.com/",
        api_key="secret",
        region="norwayeast",
    )
    assert settings.estimate_cost_usd(500) == 0.0
