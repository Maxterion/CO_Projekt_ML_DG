"""Mechanizm retry z narastajacym opoznieniem (exponential backoff + Retry-After) oraz cache wynikow."""

from __future__ import annotations

import hashlib
import json
import random
import threading
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")


def parse_retry_after_seconds(headers: Mapping[str, str] | None) -> float | None:
    """Odczytuje sugerowany czas odczekania z naglowkow Retry-After lub x-ms-retry-after-ms."""
    if not headers:
        return None
    lowered = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    ms_val = lowered.get("x-ms-retry-after-ms")
    if ms_val:
        try:
            parsed_ms = float(ms_val)
            if parsed_ms > 0:
                return round(parsed_ms / 1000.0, 3)
        except ValueError:
            pass

    sec_val = lowered.get("retry-after")
    if sec_val:
        try:
            parsed_sec = float(sec_val)
            if parsed_sec > 0:
                return parsed_sec
        except ValueError:
            pass
    return None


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

    Respektuje atrybut `retry_after_seconds` na wyjatku (np. z naglowka HTTP 429 Retry-After).
    Nie ponawia bledow konfiguracji ani autoryzacji (np. 401/403).
    """
    attempt = 0
    while True:
        try:
            return fn()
        except retryable_exceptions as exc:
            if attempt >= max_retries:
                raise
            exp_delay = min(max_delay_seconds, base_delay_seconds * (2**attempt))
            jitter = random.uniform(0.0, 0.25 * exp_delay)
            computed_delay = exp_delay + jitter

            hinted = getattr(exc, "retry_after_seconds", None)
            if isinstance(hinted, (int, float)) and hinted > 0:
                # Respektuj wymog serwera (z bezpiecznym limitem gornym 60 s)
                wait_seconds = min(60.0, max(float(hinted), computed_delay))
            else:
                wait_seconds = computed_delay

            sleep_fn(wait_seconds)
            attempt += 1


class ResponseCache:
    """Bezpieczny watkowo cache plikowy JSON dla surowych odpowiedzi NLP z chmury Azure."""

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self._store: dict[str, dict[str, Any]] = {}
        self._load()

    @staticmethod
    def build_nlp_key(
        text: str,
        *,
        region: str,
        language: str = "pl",
        enable_pii_check: bool = True,
    ) -> str:
        """Buduje klucz dla surowej odpowiedzi Azure AI Language wspoldzielony miedzy wariantami."""
        payload = json.dumps(
            {
                "schema": "cloud_nlp_v2",
                "region": region.strip().lower(),
                "language": language.strip().lower(),
                "enable_pii": bool(enable_pii_check),
                "text": " ".join(text.split()),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def build_key(
        variant: str,
        model_name: str,
        title: str,
        description: str,
        department: str,
    ) -> str:
        """Zachowany dla kompatybilnosci klucz pelnego rekordu."""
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

    def set_many(self, items: Mapping[str, dict[str, Any]]) -> None:
        if not items:
            return
        with self._lock:
            self._store.update(items)
            self._save()

    def clear(self) -> None:
        with self._lock:
            self._store = {}
            if self.cache_path.exists():
                self.cache_path.unlink()

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


def count_azure_text_records(text: str) -> int:
    """Zwraca liczbe rekordow tekstowych wg taryfikatora Azure AI Language (1 rekord = do 1000 znakow)."""
    char_len = len(text)
    if char_len <= 0:
        return 1
    return max(1, (char_len + 999) // 1000)


class F0UsageTracker:
    """Trwaly, bezpieczny watkowo rejestr miesiecznego zuzycia rekordow tekstowych Azure AI Language F0.

    Dane sa przechowywane w pliku JSON z podzialem na miesiac rozliczeniowy (YYYY-MM)
    oraz znormalizowany adres endpointu zasobu Azure, dzieki czemu przetrwaja odswiezenie
    przegladarki (F5), restart serwera Streamlit oraz uruchomienia skryptow CLI.
    """

    def __init__(self, usage_path: Path, *, monthly_limit: int = 5000) -> None:
        self.usage_path = usage_path
        self.monthly_limit = monthly_limit
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_endpoint(endpoint: str) -> str:
        cleaned = (endpoint or "").strip().lower().rstrip("/")
        return cleaned or "unconfigured"

    @staticmethod
    def _current_month_key(now: datetime | None = None) -> str:
        dt = now or datetime.now(timezone.utc)
        return dt.strftime("%Y-%m")

    def _read_disk(self) -> dict[str, Any]:
        if not self.usage_path.exists():
            return {"months": {}}
        try:
            parsed = json.loads(self.usage_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and isinstance(parsed.get("months"), dict):
                return parsed
        except (OSError, json.JSONDecodeError):
            pass
        return {"months": {}}

    def _write_disk(self, data: dict[str, Any]) -> None:
        self.usage_path.parent.mkdir(parents=True, exist_ok=True)
        self.usage_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    def record_usage(
        self,
        *,
        endpoint: str,
        kind: str,
        text_records: int,
        http_requests: int = 1,
        month_key: str | None = None,
    ) -> dict[str, Any]:
        """Rejestruje faktycznie wyslane i przetworzone przez Azure rekordy tekstowe (HTTP 200)."""
        if text_records <= 0:
            return self.get_monthly_summary(endpoint=endpoint, month_key=month_key)

        m_key = month_key or self._current_month_key()
        ep_key = self._normalize_endpoint(endpoint)

        with self._lock:
            store = self._read_disk()
            months = store.setdefault("months", {})
            month_bucket = months.setdefault(m_key, {})
            entry = month_bucket.setdefault(
                ep_key,
                {
                    "text_records_used": 0,
                    "http_requests": 0,
                    "by_task": {},
                    "last_updated_utc": "",
                },
            )
            entry["text_records_used"] = int(entry.get("text_records_used", 0)) + int(text_records)
            entry["http_requests"] = int(entry.get("http_requests", 0)) + int(http_requests)
            by_task = entry.setdefault("by_task", {})
            by_task[kind] = int(by_task.get(kind, 0)) + int(text_records)
            entry["last_updated_utc"] = datetime.now(timezone.utc).isoformat()
            self._write_disk(store)
            return self._format_summary(entry, m_key, ep_key)

    def get_monthly_summary(
        self,
        *,
        endpoint: str,
        month_key: str | None = None,
    ) -> dict[str, Any]:
        """Odczytuje aktualne zuzycie miesieczne dla wskazanego zasobu Azure."""
        m_key = month_key or self._current_month_key()
        ep_key = self._normalize_endpoint(endpoint)
        with self._lock:
            store = self._read_disk()
            entry = store.get("months", {}).get(m_key, {}).get(ep_key, {})
            return self._format_summary(entry, m_key, ep_key)

    def reset_monthly_usage(
        self,
        *,
        endpoint: str,
        month_key: str | None = None,
    ) -> None:
        """Zeruje lokalny licznik miesieczny dla podanego zasobu (np. po odtworzeniu zasobu Azure)."""
        m_key = month_key or self._current_month_key()
        ep_key = self._normalize_endpoint(endpoint)
        with self._lock:
            store = self._read_disk()
            month_bucket = store.get("months", {}).get(m_key, {})
            if ep_key in month_bucket:
                del month_bucket[ep_key]
                self._write_disk(store)

    def _format_summary(self, entry: Mapping[str, Any], month_key: str, ep_key: str) -> dict[str, Any]:
        used = int(entry.get("text_records_used", 0))
        reqs = int(entry.get("http_requests", 0))
        remaining = max(0, self.monthly_limit - used)
        ratio = min(1.0, used / self.monthly_limit) if self.monthly_limit > 0 else 0.0
        return {
            "month": month_key,
            "endpoint": ep_key,
            "text_records_used": used,
            "monthly_limit": self.monthly_limit,
            "remaining_records": remaining,
            "usage_ratio": round(ratio, 4),
            "http_requests": reqs,
            "by_task": dict(entry.get("by_task", {})),
            "last_updated_utc": str(entry.get("last_updated_utc", "")),
        }

