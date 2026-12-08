"""Skrypt uruchamiajacy ewaluacje i generujacy pliki w sample_outputs/."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.azure_language_client import AzureLanguageTriageClient
from src.baseline import LocalHeuristicClassifier
from src.config import DATA_DIR, SAMPLE_OUTPUTS_DIR, load_settings
from src.data_loader import load_eval_dataframe, load_tickets_csv
from src.metrics import evaluate_variant_predictions
from src.models import TicketInput, TriageResult


def _build_eval_tickets(eval_df) -> list[TicketInput]:
    tickets: list[TicketInput] = []
    for _, row in eval_df.iterrows():
        tickets.append(
            TicketInput(
                ticket_id=str(row["ticket_id"]),
                title=str(row["title"]),
                description=str(row["description"]),
                department=str(row.get("department", "Nieokreślony")),
            )
        )
    return tickets


def _render_markdown_report(comparison: dict) -> str:
    variants = comparison["variants"]
    lines = [
        "# Raport z ewaluacji systemu triage Helpdesk IT (Azure AI Language)",
        "",
        f"- Data wygenerowania: `{comparison['generated_at']}`",
        f"- Tryb wykonania: `{comparison['mode']}`",
        f"- Liczba rekordów testowych: `{comparison['eval_records']}`",
        "",
        "## Porównanie wariantów",
        "",
        "| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | Śr. czas [ms] | Rekordy Azure F0 | Błędy |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for v in variants:
        sys_f1 = v["entity_metrics"]["system_name"]["f1"]
        lines.append(
            f"| {v['variant']} | {v['category_accuracy']:.2%} | {v['category_macro_f1']:.4f} | "
            f"{v['priority_accuracy']:.2%} | {v['priority_macro_f1']:.4f} | {sys_f1:.4f} | "
            f"{v['avg_latency_ms']:.2f} | {v.get('total_text_records', 0)} | {v['error_count']} |"
        )

    best = variants[-1]
    lines.extend(
        [
            "",
            f"## Przypadki testowe (pierwsze 15 rekordów — wariant `{best['variant']}`)",
            "",
            "| ID | Tytuł | Oczekiwana kat. | Otrzymana kat. | Oczekiwany prio. | Otrzymany prio. | Zgodność | Uwagi |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for case in best["cases"][:15]:
        ok_str = "TAK" if case["exact_match"] else "NIE"
        title_short = case["title"][:45] + ("..." if len(case["title"]) > 45 else "")
        note_short = (case["notes"] or "-")[:55]
        lines.append(
            f"| {case['ticket_id']} | {title_short} | {case['expected_category']} | "
            f"{case['predicted_category']} | {case['expected_priority']} | "
            f"{case['predicted_priority']} | {ok_str} | {note_short} |"
        )

    if best["errors"]:
        lines.extend(["", f"## Analiza błędnych przypadków ({best['variant']})", ""])
        for err in best["errors"]:
            lines.append(
                f"- **{err['ticket_id']}** ({err['title']}): "
                f"kat `{err['expected_category']}` -> `{err['predicted_category']}`, "
                f"prio `{err['expected_priority']}` -> `{err['predicted_priority']}`"
            )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Uruchamia ewaluacje wariantow klasyfikacji i zapisuje sample_outputs/."
    )
    parser.add_argument(
        "--baseline-only",
        action="store_true",
        help="Uruchom wylacznie lokalny baseline (bez wywolan Azure AI Language).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Pomin lokalny cache podczas wywolan Azure.",
    )
    args = parser.parse_args()

    SAMPLE_OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    eval_df = load_eval_dataframe(DATA_DIR / "tickets_eval.csv")
    eval_tickets = _build_eval_tickets(eval_df)
    demo_tickets = load_tickets_csv(DATA_DIR / "tickets_demo.csv")

    baseline = LocalHeuristicClassifier(data_dir=DATA_DIR)
    baseline_eval_preds = [baseline.analyze_ticket(t) for t in eval_tickets]
    variants_reports = [
        evaluate_variant_predictions(eval_df, baseline_eval_preds, "local_baseline")
    ]

    demo_results: list[TriageResult] = []
    mode = "baseline_only"

    if not args.baseline_only:
        settings = load_settings()
        if not settings.is_configured:
            print(
                "UWAGA: Brak kluczy Azure w .env. Zapisuje wyłącznie lokalny baseline."
            )
        else:
            client = AzureLanguageTriageClient(settings, data_dir=DATA_DIR)
            use_cache = not args.no_cache
            for variant_name in ("azure_language_standard", "azure_language_sla_hybrid"):
                print(f"Ewaluacja wariantu Azure: {variant_name} ({len(eval_tickets)} rekordów)...")
                preds = []
                for t in eval_tickets:
                    res = client.analyze_ticket(t, variant=variant_name, use_cache=use_cache)
                    preds.append(res)
                    if not res.cache_hit:
                        time.sleep(0.25)
                variants_reports.append(
                    evaluate_variant_predictions(eval_df, preds, variant_name)
                )

            print(f"Przetwarzanie zbioru demo ({len(demo_tickets)} rekordów)...")
            demo_results = []
            for t in demo_tickets:
                res = client.analyze_ticket(
                    t, variant="azure_language_sla_hybrid", use_cache=use_cache
                )
                demo_results.append(res)
                if not res.cache_hit:
                    time.sleep(0.25)
            mode = "azure_language_plus_baseline"

    if not demo_results:
        demo_results = [baseline.analyze_ticket(t) for t in demo_tickets]

    comparison_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "eval_records": len(eval_tickets),
        "variants": variants_reports,
    }

    (SAMPLE_OUTPUTS_DIR / "demo_results.json").write_text(
        json.dumps([r.to_dict() for r in demo_results], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (SAMPLE_OUTPUTS_DIR / "eval_comparison.json").write_text(
        json.dumps(comparison_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (SAMPLE_OUTPUTS_DIR / "eval_report.md").write_text(
        _render_markdown_report(comparison_payload),
        encoding="utf-8",
    )

    print("Zapisano wyniki w katalogu sample_outputs/:")
    print(" - sample_outputs/demo_results.json")
    print(" - sample_outputs/eval_comparison.json")
    print(" - sample_outputs/eval_report.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
