"""Wykrywanie duplikatow i semantycznie podobnych zgloszen IT (TF-IDF char n-gram + Cosine Similarity)."""

from __future__ import annotations

from dataclasses import replace
import re
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.models import TriageResult

DEFAULT_DUPLICATE_THRESHOLD: float = 0.45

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
        for tok in re.findall(r"[a-ząćęłńóśźż0-9_.-]{2,}", cleaned)
        if tok not in _POLISH_HELPDESK_STOPWORDS
    ]
    return " ".join(tokens)


def compute_similarity_matrix(results: list[TriageResult]) -> list[list[float]]:
    """Oblicza macierz podobienstwa kosinusowego NxN z wykorzystaniem n-gramow znakowych char_wb (3..5)."""
    if len(results) < 2:
        return [[1.0]] if len(results) == 1 else []

    corpus = [_build_similarity_text(r) for r in results]
    if not any(c.strip() for c in corpus):
        n = len(results)
        return [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=1,
        sublinear_tf=True,
    )
    tfidf = vectorizer.fit_transform(corpus)
    sim = cosine_similarity(tfidf)
    return sim.tolist()


def annotate_queue_duplicates(
    results: list[TriageResult],
    *,
    threshold: float = DEFAULT_DUPLICATE_THRESHOLD,
) -> list[TriageResult]:
    """Oznacza w kolejce zgloszenia bedace potencjalnymi duplikatami wczesniejszych zgloszen (j < i).

    Dla kazdego rekordu `i` szuka wsrod wczesniejszych rekordow `j < i` najblizszego semantycznie
    zgloszenia; jesli podobienstwo >= `threshold`, ustawia `duplicate_of = results[j].ticket_id`
    oraz `similarity_score`. Dla rekordu pierwotnego zapisuje jego najwyzsze podobienstwo w parze.
    """
    if len(results) < 2:
        return [replace(r, duplicate_of="", similarity_score=0.0) for r in results]

    sim_matrix = compute_similarity_matrix(results)
    annotated: list[TriageResult] = []

    for i, res in enumerate(results):
        best_prev_idx = -1
        best_prev_sim = 0.0
        for j in range(i):
            if results[j].ticket_id == res.ticket_id:
                continue
            s = float(sim_matrix[i][j])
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
                (float(sim_matrix[i][k]) for k in range(len(results)) if k != i),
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
) -> list[dict[str, Any]]:
    """Zwraca posortowana malejaco liste wykrytych par potencjalnych duplikatow w kolejce."""
    if len(results) < 2:
        return []

    sim_matrix = compute_similarity_matrix(results)
    pairs: list[dict[str, Any]] = []
    n = len(results)
    for i in range(n):
        for j in range(i + 1, n):
            if results[i].ticket_id == results[j].ticket_id:
                continue
            score = float(sim_matrix[i][j])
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

    combined = [target, *candidates]
    sim_matrix = compute_similarity_matrix(combined)
    row0 = sim_matrix[0]

    matches: list[dict[str, Any]] = []
    for idx, cand in enumerate(candidates, start=1):
        score = float(row0[idx])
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
