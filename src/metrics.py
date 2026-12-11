"""Obliczanie miar jakosci klasyfikacji, ekstrakcji pol (NER), czasu oraz zuzycia F0."""

from __future__ import annotations

from typing import Any

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score

from src.models import CATEGORIES, PRIORITIES, TriageResult


def _normalize_entity(value: str) -> str:
    return " ".join((value or "").strip().lower().split())


def compute_entity_field_metrics(
    expected_values: list[str],
    predicted_values: list[str],
) -> dict[str, float]:
    """Oblicza Precision, Recall i F1 dla wyodrebnionego pola tekstowego.

    Zasada dopasowania: po normalizacji (lowercase, pojedyncze spacje), jesli
    prawda odniesienia i predykcja sa niepuste i jedna zawiera druga (lub sa rowne),
    uznajemy pole za trafione (TP). Pozwala to uczciwie ocenic np. 'Comarch ERP' vs 'Comarch ERP Optima'.
    """
    tp = 0
    fp = 0
    fn = 0
    for exp_raw, pred_raw in zip(expected_values, predicted_values):
        exp = _normalize_entity(exp_raw)
        pred = _normalize_entity(pred_raw)
        if not exp and not pred:
            continue
        if exp and pred:
            if exp == pred or exp in pred or pred in exp:
                tp += 1
            else:
                fp += 1
                fn += 1
        elif pred and not exp:
            fp += 1
        elif exp and not pred:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def evaluate_variant_predictions(
    eval_df: pd.DataFrame,
    predictions: list[TriageResult],
    variant_name: str,
) -> dict[str, Any]:
    """Oblicza pelny pakiet miar dla jednego wariantu na zbiorze ewaluacyjnym."""
    if len(eval_df) != len(predictions):
        raise ValueError("Liczba rekordów testowych i predykcji musi być identyczna.")

    y_cat_true = eval_df["expected_category"].astype(str).tolist()
    y_cat_pred = [p.category for p in predictions]

    y_prio_true = eval_df["expected_priority"].astype(str).tolist()
    y_prio_pred = [p.priority for p in predictions]

    cat_acc = round(float(accuracy_score(y_cat_true, y_cat_pred)), 4)
    cat_f1 = round(
        float(f1_score(y_cat_true, y_cat_pred, labels=list(CATEGORIES), average="macro", zero_division=0)),
        4,
    )
    cat_cm = confusion_matrix(y_cat_true, y_cat_pred, labels=list(CATEGORIES)).tolist()

    prio_acc = round(float(accuracy_score(y_prio_true, y_prio_pred)), 4)
    prio_f1 = round(
        float(f1_score(y_prio_true, y_prio_pred, labels=list(PRIORITIES), average="macro", zero_division=0)),
        4,
    )
    prio_cm = confusion_matrix(y_prio_true, y_prio_pred, labels=list(PRIORITIES)).tolist()

    sys_metrics = compute_entity_field_metrics(
        eval_df.get("expected_system", pd.Series([""] * len(eval_df))).astype(str).tolist(),
        [p.entities.system_name for p in predictions],
    )
    err_metrics = compute_entity_field_metrics(
        eval_df.get("expected_error_code", pd.Series([""] * len(eval_df))).astype(str).tolist(),
        [p.entities.error_code for p in predictions],
    )
    dev_metrics = compute_entity_field_metrics(
        eval_df.get("expected_device", pd.Series([""] * len(eval_df))).astype(str).tolist(),
        [p.entities.device for p in predictions],
    )

    latencies = [p.latency_ms for p in predictions]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    confidences = [p.confidence_score for p in predictions]
    avg_confidence = round(sum(confidences) / len(confidences), 4) if confidences else 0.0
    needs_review_count = sum(1 for p in predictions if p.needs_human_review)
    total_text_records = sum(p.text_records_used for p in predictions)
    cache_hits = sum(1 for p in predictions if p.cache_hit)
    total_cost_usd = round(sum(p.estimated_cost_usd for p in predictions), 6)

    case_rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for idx, (_, row) in enumerate(eval_df.iterrows()):
        pred = predictions[idx]
        cat_ok = pred.category == row["expected_category"]
        prio_ok = pred.priority == row["expected_priority"]
        case_entry = {
            "ticket_id": pred.ticket_id,
            "title": pred.title,
            "ticket_type": pred.ticket_type,
            "expected_category": row["expected_category"],
            "predicted_category": pred.category,
            "expected_priority": row["expected_priority"],
            "predicted_priority": pred.priority,
            "category_match": cat_ok,
            "priority_match": prio_ok,
            "exact_match": cat_ok and prio_ok,
            "confidence_score": pred.confidence_score,
            "needs_human_review": pred.needs_human_review,
            "expected_system": str(row.get("expected_system", "")),
            "predicted_system": pred.entities.system_name,
            "expected_error_code": str(row.get("expected_error_code", "")),
            "predicted_error_code": pred.entities.error_code,
            "expected_device": str(row.get("expected_device", "")),
            "predicted_device": pred.entities.device,
            "latency_ms": pred.latency_ms,
            "cache_hit": pred.cache_hit,
            "estimated_cost_usd": pred.estimated_cost_usd,
            "notes": pred.confidence_note,
        }
        case_rows.append(case_entry)
        if not (cat_ok and prio_ok):
            errors.append(case_entry)

    return {
        "variant": variant_name,
        "total_records": len(predictions),
        "category_accuracy": cat_acc,
        "category_macro_f1": cat_f1,
        "category_labels": list(CATEGORIES),
        "category_confusion_matrix": cat_cm,
        "priority_accuracy": prio_acc,
        "priority_macro_f1": prio_f1,
        "priority_labels": list(PRIORITIES),
        "priority_confusion_matrix": prio_cm,
        "entity_metrics": {
            "system_name": sys_metrics,
            "error_code": err_metrics,
            "device": dev_metrics,
        },
        "avg_latency_ms": avg_latency_ms,
        "avg_confidence_score": avg_confidence,
        "needs_review_count": needs_review_count,
        "total_text_records": total_text_records,
        "cache_hits": cache_hits,
        "total_cost_usd": total_cost_usd,
        "error_count": len(errors),
        "errors": errors,
        "cases": case_rows,
    }
