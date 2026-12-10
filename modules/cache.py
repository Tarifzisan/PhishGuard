"""Tiny thread-safe in-memory cache with an expiry time (no dependencies)."""

import copy
import threading
import time


class TTLCache:

    def __init__(self, ttl, max_entries=256):
        self.ttl = ttl
        self.max_entries = max_entries
        self._data = {}
        self._lock = threading.Lock()

    def get(self, key):
        """Return a COPY of the cached value, or None if missing/expired."""
        with self._lock:
            entry = self._data.get(key)

            if not entry:
                return None

            if entry[0] <= time.monotonic():
                del self._data[key]
                return None

            return copy.deepcopy(entry[1])

    def set(self, key, value):
        now = time.monotonic()

        with self._lock:
            for k in [k for k, (expires, _) in self._data.items() if expires <= now]:
                del self._data[k]

            while len(self._data) >= self.max_entries:
                del self._data[min(self._data, key=lambda k: self._data[k][0])]

            self._data[key] = (now + self.ttl, copy.deepcopy(value))

    def clear(self):
        with self._lock:
            self._data.clear()
