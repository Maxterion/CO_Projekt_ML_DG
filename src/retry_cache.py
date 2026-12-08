"""Mechanizm retry z narastajacym opoznieniem (exponential backoff) oraz cache wynikow."""

from __future__ import annotations

import hashlib
import json
import random
import threading
import time
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    max_retries: int = 3,
    base_delay_seconds: float = 1.0,
    max_delay_seconds: float = 12.0,
    retryable_exceptions: tuple[type[BaseException], ...] = (),
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Wykonuje funkcje z ponawianiem dla bledow przejsciowych i limitow API.

    Nie ponawia bledow konfiguracji ani autoryzacji (np. 401/403).
    """
    attempt = 0
    while True:
        try:
            return fn()
        except retryable_exceptions:
            if attempt >= max_retries:
                raise
            delay = min(max_delay_seconds, base_delay_seconds * (2**attempt))
            jitter = random.uniform(0.0, 0.25 * delay)
            sleep_fn(delay + jitter)
            attempt += 1


class ResponseCache:
    """Prosty, bezpieczny watkowo cache plikowy JSON dla wynikow analizy zgloszen."""

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self._store: dict[str, dict[str, Any]] = {}
        self._load()

    @staticmethod
    def build_key(
        variant: str,
        model_name: str,
        title: str,
        description: str,
        department: str,
    ) -> str:
        payload = json.dumps(
            {
                "variant": variant.strip(),
                "model": model_name.strip(),
                "title": " ".join(title.split()),
                "description": " ".join(description.split()),
                "department": " ".join(department.split()),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _load(self) -> None:
        if not self.cache_path.exists():
            self._store = {}
            return
        try:
            raw = self.cache_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                self._store = parsed
        except (OSError, json.JSONDecodeError):
            self._store = {}

    def _save(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(self._store, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._store.get(key)
            return dict(entry) if entry is not None else None

    def set(self, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._store[key] = value
            self._save()

    def clear(self) -> None:
        with self._lock:
            self._store = {}
            if self.cache_path.exists():
                self.cache_path.unlink()

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)
