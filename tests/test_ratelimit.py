import threading

import pytest

from modules.ratelimit import RateLimiter


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return Clock()


def test_allows_up_to_the_limit_then_blocks(clock):
    limiter = RateLimiter(clock=clock)
    rules = [(3, 60)]

    assert [limiter.check("a", rules)[0] for _ in range(3)] == [True, True, True]
    allowed, retry_after = limiter.check("a", rules)

    assert allowed is False and retry_after == 60


def test_retry_after_counts_down_and_window_slides(clock):
    limiter = RateLimiter(clock=clock)
    rules = [(2, 60)]
    limiter.check("a", rules)          # t = 0
    clock.advance(20)
    limiter.check("a", rules)          # t = 20

    clock.advance(10)                  # t = 30, blocked until the first hit expires at t = 60
    allowed, retry_after = limiter.check("a", rules)
    assert (allowed, retry_after) == (False, 30)

    clock.advance(30)                  # t = 60
    assert limiter.check("a", rules)[0] is True


def test_blocked_attempts_do_not_extend_the_block(clock):
    limiter = RateLimiter(clock=clock)
    rules = [(1, 60)]
    limiter.check("a", rules)

    for _ in range(20):
        clock.advance(2)
        assert limiter.check("a", rules)[0] is False

    clock.advance(30)                  # 70 s after the only recorded hit
    assert limiter.check("a", rules)[0] is True


def test_all_rules_must_pass_and_the_longest_wait_is_reported(clock):
    limiter = RateLimiter(clock=clock)
    rules = [(2, 60), (3, 3600)]       # 2 per minute, 3 per hour

    limiter.check("a", rules)
    limiter.check("a", rules)
    clock.advance(61)
    limiter.check("a", rules)          # third hit of the hour

    clock.advance(61)
    allowed, retry_after = limiter.check("a", rules)

    assert allowed is False
    assert retry_after > 3000          # blocked by the hourly rule, not the minute rule


def test_keys_are_independent(clock):
    limiter = RateLimiter(clock=clock)

    assert limiter.check("a", [(1, 60)])[0] is True
    assert limiter.check("a", [(1, 60)])[0] is False
    assert limiter.check("b", [(1, 60)])[0] is True


def test_no_rules_means_no_limit(clock):
    assert RateLimiter(clock=clock).check("a", []) == (True, 0)


def test_memory_is_bounded(clock):
    limiter = RateLimiter(clock=clock, max_keys=5)

    for i in range(50):
        limiter.check(f"ip{i}", [(1, 60)])

    assert len(limiter._hits) == 5


def test_reset_clears_everything(clock):
    limiter = RateLimiter(clock=clock)
    limiter.check("a", [(1, 60)])
    limiter.reset()

    assert limiter.check("a", [(1, 60)])[0] is True


def test_exact_limit_is_enforced_under_concurrency():
    limiter = RateLimiter()
    results = []

    def worker():
        results.append(limiter.check("shared", [(10, 60)])[0])

    threads = [threading.Thread(target=worker) for _ in range(60)]
    [t.start() for t in threads]
    [t.join() for t in threads]

    assert results.count(True) == 10 and results.count(False) == 50
