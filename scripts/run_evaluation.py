"""Skrypt uruchamiajacy ewaluacje wsadowa (Batch API) i generujacy pliki w sample_outputs/."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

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


def _save_confusion_matrix_png(
    matrix: list[list[int]],
    labels: list[str],
    title: str,
    out_path: Path,
) -> None:
    fig, ax = plt.subplots(figsize=(6.4, 4.8), dpi=150)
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
            ax.text(j, i, str(matrix[i][j]), ha="center", va="center", color="black", fontsize=9)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _render_markdown_report(comparison: dict) -> str:
    variants = comparison["variants"]
    lines = [
        "# Raport z ewaluacji systemu triage Helpdesk IT (Azure AI Language — Poziom A)",
        "",
        f"- Data wygenerowania: `{comparison['generated_at']}`",
        f"- Tryb wykonania: `{comparison['mode']}`",
        f"- Liczba rekordów testowych: `{comparison['eval_records']}`",
        "",
        "## Porównanie wariantów",
        "",
        "| Wariant | Kategoria Acc | Kategoria Macro-F1 | Priorytet Acc | Priorytet Macro-F1 | NER System F1 | NER Kod F1 | NER Sprzęt F1 | Śr. czas [ms] | Rekordy Azure F0 | Cache | Błędy |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for v in variants:
        sys_f1 = v["entity_metrics"]["system_name"]["f1"]
        err_f1 = v["entity_metrics"]["error_code"]["f1"]
        dev_f1 = v["entity_metrics"]["device"]["f1"]
        lines.append(
            f"| {v['variant']} | {v['category_accuracy']:.2%} | {v['category_macro_f1']:.4f} | "
            f"{v['priority_accuracy']:.2%} | {v['priority_macro_f1']:.4f} | {sys_f1:.4f} | "
            f"{err_f1:.4f} | {dev_f1:.4f} | {v['avg_latency_ms']:.2f} | "
            f"{v.get('total_text_records', 0)} | {v.get('cache_hits', 0)} | {v['error_count']} |"
        )

    best = variants[-1]
    lines.extend(
        [
            "",
            f"## Przypadki testowe (pierwsze 15 rekordów — wariant `{best['variant']}`)",
            "",
            "| ID | Typ ITIL | Dane wejściowe (tytuł) | Oczekiwana kat. | Otrzymana kat. | Oczekiwany prio. | Otrzymany prio. | Zgodność | Uwagi |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for case in best["cases"][:15]:
        ok_str = "TAK" if case["exact_match"] else "NIE"
        title_short = case["title"][:42] + ("..." if len(case["title"]) > 42 else "")
        note_parts: list[str] = []
        if case.get("expected_system"):
            note_parts.append(f"system: {case['expected_system']}")
        if case.get("expected_error_code"):
            note_parts.append(f"kod: {case['expected_error_code']}")
        if case.get("expected_device"):
            note_parts.append(f"sprzęt: {case['expected_device']}")
        notes_str = "; ".join(note_parts) if note_parts else str(case.get("notes", ""))
        lines.append(
            f"| {case['ticket_id']} | {case.get('ticket_type', 'Incydent')} | {title_short} | "
            f"{case['expected_category']} | {case['predicted_category']} | "
            f"{case['expected_priority']} | {case['predicted_priority']} | {ok_str} | {notes_str} |"
        )

    lines.extend(["", f"## Analiza błędnych przypadków ({best['variant']})", ""])
    if best["errors"]:
        for err in best["errors"]:
            lines.append(
                f"- **{err['ticket_id']}** ({err['title']}): "
                f"kat `{err['expected_category']}` -> `{err['predicted_category']}`, "
                f"prio `{err['expected_priority']}` -> `{err['predicted_priority']}`"
            )
    else:
        lines.append("Brak błędów klasyfikacji kategorii i priorytetu na zbiorze testowym (32/32 zgodne).")

    for other in variants[:-1]:
        if other.get("errors"):
            lines.extend(["", f"### Przykładowe błędy wariantu porównawczego `{other['variant']}` ({other['error_count']} łącznie)", ""])
            for err in other["errors"][:5]:
                lines.append(
                    f"- **{err['ticket_id']}** ({err['title']}): "
                    f"kat `{err['expected_category']}` -> `{err['predicted_category']}`, "
                    f"prio `{err['expected_priority']}` -> `{err['predicted_priority']}`"
                )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Uruchamia ewaluacje wsadowa wariantow klasyfikacji i zapisuje sample_outputs/."
    )
    parser.add_argument(
        "--baseline-only",
        action="store_true",
        help="Uruchom wylacznie lokalny baseline (bez wywolan Azure AI Language).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Pomin lokalny cache cloud_nlp podczas wywolan Azure.",
    )
    args = parser.parse_args()

    SAMPLE_OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    eval_df = load_eval_dataframe(DATA_DIR / "tickets_eval.csv")
    eval_tickets = _build_eval_tickets(eval_df)
    demo_tickets = load_tickets_csv(DATA_DIR / "tickets_demo.csv")

    baseline = LocalHeuristicClassifier(data_dir=DATA_DIR)
    baseline_eval_preds = baseline.analyze_tickets_batch(eval_tickets)
    variants_reports = [
        evaluate_variant_predictions(eval_df, baseline_eval_preds, "local_baseline")
    ]

    demo_results: list[TriageResult] = []
    mode = "baseline_only"

    if not args.baseline_only:
        settings = load_settings()
        if not settings.is_configured:
            print("UWAGA: Brak kluczy Azure w .env. Zapisuje wyłącznie lokalny baseline.")
        else:
            client = AzureLanguageTriageClient(settings, data_dir=DATA_DIR)
            use_cache = not args.no_cache
            for variant_name in ("azure_language_standard", "azure_language_sla_hybrid"):
                print(
                    f"Ewaluacja wsadowa Batch API dla wariantu: {variant_name} ({len(eval_tickets)} rekordów)..."
                )
                preds = client.analyze_tickets_batch(
                    eval_tickets,
                    variant=variant_name,
                    use_cache=use_cache,
                )
                variants_reports.append(
                    evaluate_variant_predictions(eval_df, preds, variant_name)
                )

            print(f"Przetwarzanie wsadowe zbioru demo ({len(demo_tickets)} rekordów)...")
            demo_results = client.analyze_tickets_batch(
                demo_tickets,
                variant="azure_language_sla_hybrid",
                use_cache=use_cache,
            )
            mode = "azure_language_plus_baseline"

    if not demo_results:
        demo_results = baseline.analyze_tickets_batch(demo_tickets)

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

    best_report = variants_reports[-1]
    _save_confusion_matrix_png(
        best_report["category_confusion_matrix"],
        best_report["category_labels"],
        f"Macierz pomyłek — Kategoria ({best_report['variant']})",
        SAMPLE_OUTPUTS_DIR / "confusion_matrix_category.png",
    )
    _save_confusion_matrix_png(
        best_report["priority_confusion_matrix"],
        best_report["priority_labels"],
        f"Macierz pomyłek — Priorytet ({best_report['variant']})",
        SAMPLE_OUTPUTS_DIR / "confusion_matrix_priority.png",
    )

    print("Zapisano wyniki w katalogu sample_outputs/:")
    print(" - sample_outputs/demo_results.json")
    print(" - sample_outputs/eval_comparison.json")
    print(" - sample_outputs/eval_report.md")
    print(" - sample_outputs/confusion_matrix_category.png")
    print(" - sample_outputs/confusion_matrix_priority.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
