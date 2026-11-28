"""Tests for the shared limit on live analyses started by guests."""

import threading

from opspilot.quota import GUEST_RUNS_PER_HOUR, WINDOW_SECONDS, GuestRunBudget


def test_runs_are_allowed_until_the_budget_is_used_up():
    budget = GuestRunBudget(max_runs=3)
    assert [budget.try_start(now=10.0) for _ in range(5)] == [True, True, True, False, False]
    assert budget.has_room(now=10.0) is False


def test_checking_for_room_does_not_use_the_budget():
    budget = GuestRunBudget(max_runs=1)
    assert all(budget.has_room(now=1.0) for _ in range(10))
    assert budget.try_start(now=1.0) is True


def test_a_run_is_forgotten_one_window_after_it_started():
    budget = GuestRunBudget(max_runs=2, window_seconds=100)
    assert budget.try_start(now=0.0)
    assert budget.try_start(now=60.0)
    assert not budget.try_start(now=99.9)  # both runs are still inside the window
    assert budget.has_room(now=100.0)  # the first run is exactly one window old
    assert budget.try_start(now=100.0)
    assert not budget.try_start(now=159.9)
    assert budget.try_start(now=160.0)  # now the second run has left the window as well


def test_defaults_allow_a_sensible_number_of_runs_per_hour():
    budget = GuestRunBudget()
    started = sum(budget.try_start(now=0.0) for _ in range(GUEST_RUNS_PER_HOUR + 10))
    assert started == GUEST_RUNS_PER_HOUR == 40
    assert not budget.has_room(now=WINDOW_SECONDS - 1)
    assert budget.has_room(now=WINDOW_SECONDS)


def test_the_real_clock_is_used_when_no_time_is_given():
    budget = GuestRunBudget(max_runs=1)
    assert budget.try_start() is True
    assert budget.try_start() is False


def test_many_guests_at_the_same_moment_cannot_exceed_the_budget():
    budget = GuestRunBudget(max_runs=25)
    results: list[bool] = []
    all_ready = threading.Barrier(40)

    def one_guest() -> None:
        all_ready.wait()  # all threads start together
        results.append(budget.try_start(now=5.0))

    threads = [threading.Thread(target=one_guest) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results.count(True) == 25
    assert results.count(False) == 15
