"""Wykrywanie duplikatow i semantycznie podobnych zgloszen IT (TF-IDF char n-gram + Cosine Similarity)."""

from __future__ import annotations

from dataclasses import replace
import re
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.models import TriageResult

DEFAULT_DUPLICATE_THRESHOLD: float = 0.45

_TOKEN_RE = re.compile(r"[a-ząćęłńóśźż0-9_.-]{2,}")

# Usuwamy maski PII oraz techniczne identyfikatory kont/stanowisk, by nie zawyzaly sztucznie podobienstwa
_SCRUB_TOKENS_RE = re.compile(
    r"\[(?:PESEL|DOWÓD_OSOBISTY|PASZPORT|NIP|REGON|OSOBA|EMAIL|TELEFON|ADRES|ADRES_IP|DANE_FINANSOWE|IBAN|HASŁO_UKRYTE|ID_NARODOWE|PII:[^\]]+)\]"
    r"|\b(?:USR|PRD|ADM|KSG|MKT|ZAR|LOG|HR|IT|FIN|ROW|LIVE|INC|EVAL)-\d+\b",
    flags=re.IGNORECASE,
)

# Czeste polskie slowa funkcyjne i grzecznosciowe w zgloszeniach Helpdesk niebedace nosnikiem tematu usterki
_POLISH_HELPDESK_STOPWORDS: frozenset[str] = frozenset(
    {
        "proszę",
        "prosze",
        "prosimy",
        "prośba",
        "prosba",
        "zgłoszenie",
        "zgloszenie",
        "dzień",
        "dzien",
        "dobry",
        "bardzo",
        "pilnie",
        "pilne",
        "pomoc",
        "wolnej",
        "chwili",
        "wolnym",
        "terminie",
        "od",
        "do",
        "na",
        "po",
        "przy",
        "dla",
        "oraz",
        "lub",
        "ale",
        "nie",
        "się",
        "sie",
        "jest",
        "jak",
        "czy",
        "tylko",
        "przez",
        "brak",
        "problem",
        "błąd",
        "blad",
    }
)


def _build_similarity_text(res: TriageResult) -> str:
    """Buduje znormalizowana reprezentacje tekstowa zgloszenia odporna na polska fleksje i wolna od PII."""
    body = res.redacted_text if res.redacted_text else f"{res.title}. {res.summary}"
    weighted_parts = [
        res.title,
        res.title,
        " ".join(res.azure_key_phrases),
        res.entities.system_name,
        res.entities.system_name,
        res.entities.error_code,
        res.entities.error_code,
        res.entities.device,
        body,
    ]
    raw = " ".join(p for p in weighted_parts if p)
    cleaned = _SCRUB_TOKENS_RE.sub(" ", raw).lower()
    tokens = [
        tok
        for tok in _TOKEN_RE.findall(cleaned)
        if tok not in _POLISH_HELPDESK_STOPWORDS
    ]
    return " ".join(tokens)


def _fit_tfidf(corpus: list[str]):
    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=1,
        sublinear_tf=True,
    )
    return vectorizer.fit_transform(corpus)


def compute_similarity_matrix(results: list[TriageResult]) -> list[list[float]]:
    """Oblicza macierz podobienstwa kosinusowego NxN z wykorzystaniem n-gramow znakowych char_wb (3..5)."""
    if len(results) < 2:
        return [[1.0]] if len(results) == 1 else []

    corpus = [_build_similarity_text(r) for r in results]
    if not any(corpus):
        n = len(results)
        return [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]

    tfidf = _fit_tfidf(corpus)
    return cosine_similarity(tfidf).tolist()


def annotate_queue_duplicates(
    results: list[TriageResult],
    *,
    threshold: float = DEFAULT_DUPLICATE_THRESHOLD,
    sim_matrix: list[list[float]] | None = None,
) -> list[TriageResult]:
    """Oznacza w kolejce zgloszenia bedace potencjalnymi duplikatami wczesniejszych zgloszen (j < i).

    Dla kazdego rekordu `i` szuka wsrod wczesniejszych rekordow `j < i` najblizszego semantycznie
    zgloszenia; jesli podobienstwo >= `threshold`, ustawia `duplicate_of = results[j].ticket_id`
    oraz `similarity_score`. Dla rekordu pierwotnego zapisuje jego najwyzsze podobienstwo w parze.
    """
    if len(results) < 2:
        return [replace(r, duplicate_of="", similarity_score=0.0) for r in results]

    matrix = sim_matrix if sim_matrix is not None else compute_similarity_matrix(results)
    annotated: list[TriageResult] = []
    total = len(results)

    for i, res in enumerate(results):
        row = matrix[i]
        best_prev_idx = -1
        best_prev_sim = 0.0
        for j in range(i):
            if results[j].ticket_id == res.ticket_id:
                continue
            s = float(row[j])
            if s > best_prev_sim:
                best_prev_sim = s
                best_prev_idx = j

        if best_prev_idx >= 0 and best_prev_sim >= threshold:
            # Jesli wczesniejsze zgloszenie samo wskazuje na jeszcze starszy oryginal, wskaz korzen klastra
            root_id = annotated[best_prev_idx].duplicate_of or results[best_prev_idx].ticket_id
            annotated.append(
                replace(
                    res,
                    duplicate_of=root_id,
                    similarity_score=round(best_prev_sim, 3),
                )
            )
        else:
            # Sprawdz najwyzsze podobienstwo do dowolnego innego rekordu (informacyjnie)
            max_any = max(
                (float(row[k]) for k in range(total) if k != i),
                default=0.0,
            )
            annotated.append(
                replace(
                    res,
                    duplicate_of="",
                    similarity_score=round(max_any, 3),
                )
            )
    return annotated


def detect_duplicate_pairs(
    results: list[TriageResult],
    *,
    threshold: float = DEFAULT_DUPLICATE_THRESHOLD,
    sim_matrix: list[list[float]] | None = None,
) -> list[dict[str, Any]]:
    """Zwraca posortowana malejaco liste wykrytych par potencjalnych duplikatow w kolejce."""
    if len(results) < 2:
        return []

    matrix = sim_matrix if sim_matrix is not None else compute_similarity_matrix(results)
    pairs: list[dict[str, Any]] = []
    n = len(results)
    for i in range(n):
        row = matrix[i]
        for j in range(i + 1, n):
            if results[i].ticket_id == results[j].ticket_id:
                continue
            score = float(row[j])
            if score >= threshold:
                pairs.append(
                    {
                        "primary_ticket_id": results[i].ticket_id,
                        "primary_title": results[i].title,
                        "duplicate_ticket_id": results[j].ticket_id,
                        "duplicate_title": results[j].title,
                        "category": results[j].category,
                        "system_name": results[j].entities.system_name or results[i].entities.system_name,
                        "similarity_score": round(score, 3),
                        "similarity_pct": f"{score:.0%}",
                    }
                )
    pairs.sort(key=lambda p: -float(p["similarity_score"]))
    return pairs


def analyze_queue_duplicates(
    results: list[TriageResult],
    *,
    threshold: float = DEFAULT_DUPLICATE_THRESHOLD,
) -> tuple[list[TriageResult], list[dict[str, Any]]]:
    """Jednokrotnie wylicza macierz TF-IDF i zwraca (kolejka_oznaczona, lista_par_duplikatow)."""
    if len(results) < 2:
        return annotate_queue_duplicates(results, threshold=threshold), []
    sim_matrix = compute_similarity_matrix(results)
    return (
        annotate_queue_duplicates(results, threshold=threshold, sim_matrix=sim_matrix),
        detect_duplicate_pairs(results, threshold=threshold, sim_matrix=sim_matrix),
    )


def find_similar_in_queue(
    target: TriageResult,
    queue: list[TriageResult],
    *,
    threshold: float = 0.38,
    top_k: int = 3,
) -> list[dict[str, Any]]:
    """Wyszukuje w istniejacej kolejce najbardziej podobne zgloszenia dla nowo analizowanego zgloszenia."""
    candidates = [q for q in queue if q.ticket_id != target.ticket_id]
    if not candidates:
        return []

    corpus = [_build_similarity_text(r) for r in (target, *candidates)]
    if not corpus[0] or not any(corpus[1:]):
        return []

    # Licz tylko wektor podobienstwa 1 x N zamiast pelnej macierzy (N+1) x (N+1)
    tfidf = _fit_tfidf(corpus)
    scores = cosine_similarity(tfidf[0:1], tfidf[1:])[0]

    matches: list[dict[str, Any]] = []
    for cand, raw_score in zip(candidates, scores):
        score = float(raw_score)
        if score >= threshold:
            matches.append(
                {
                    "ticket_id": cand.ticket_id,
                    "title": cand.title,
                    "category": cand.category,
                    "priority": cand.priority,
                    "department": cand.department,
                    "system_name": cand.entities.system_name,
                    "similarity_score": round(score, 3),
                    "similarity_pct": f"{score:.0%}",
                }
            )
    matches.sort(key=lambda m: -float(m["similarity_score"]))
    return matches[:top_k]
