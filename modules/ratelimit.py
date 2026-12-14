"""
Small in-memory sliding-window rate limiter (no dependencies).

State lives in this process only, which matches how PhishGuard is deployed
(one gunicorn worker with threads). Only ALLOWED requests are recorded, so a
blocked client cannot extend its own block by retrying.
"""

import math
import threading
import time
from collections import OrderedDict, deque


class RateLimiter:

    def __init__(self, clock=time.monotonic, max_keys=10000):
        self._clock = clock
        self._max_keys = max_keys
        self._hits = OrderedDict()
        self._lock = threading.Lock()

    def check(self, key, rules):
        """
        rules: iterable of (limit, window_seconds), all of which must pass.
        Returns (allowed, retry_after_seconds).
        """
        rules = list(rules)

        if not rules:
            return True, 0

        now = self._clock()
        longest = max(window for _limit, window in rules)

        with self._lock:
            hits = self._hits.get(key)

            if hits is None:
                hits = deque()
                self._hits[key] = hits

                while len(self._hits) > self._max_keys:
                    self._hits.popitem(last=False)  # forget the least recently used
            else:
                self._hits.move_to_end(key)

            while hits and now - hits[0] >= longest:
                hits.popleft()

            retry_after = 0

            for limit, window in rules:
                recent = [t for t in hits if now - t < window]

                if len(recent) >= limit:
                    # The moment enough old hits expire to get back under the limit
                    wait = recent[len(recent) - limit] + window - now
                    retry_after = max(retry_after, math.ceil(wait))

            if retry_after:
                return False, max(retry_after, 1)

            hits.append(now)
            return True, 0

    def reset(self):
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()
