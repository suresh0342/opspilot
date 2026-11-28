"""A limit on live analyses that all guests share.

Every guest session has its own small limit (see ``auth.py``), but a new
browser session starts a new count. Each live analysis costs money at the LLM
provider, so this module adds a second limit: one counter for all guest
sessions of this server together. When it is used up, guests can still watch
a saved run, and operators are not affected.

The counter lives in memory. It starts again when the server restarts, which
is fine for a limit that only looks at the last hour.
"""

import threading
import time
from collections import deque

GUEST_RUNS_PER_HOUR = 40
WINDOW_SECONDS = 60 * 60


class GuestRunBudget:
    """Counts the live runs that guests started within the last hour."""

    def __init__(
        self, max_runs: int = GUEST_RUNS_PER_HOUR, window_seconds: float = WINDOW_SECONDS
    ) -> None:
        """Create an unused budget of ``max_runs`` runs per ``window_seconds``."""
        self._max_runs = max_runs
        self._window_seconds = window_seconds
        self._started: deque[float] = deque()  # start times, oldest first
        # Streamlit serves every browser session in its own thread. The lock
        # makes "check the count, then add one" a single step, so two guests
        # who click at the same moment cannot both take the last run.
        self._lock = threading.Lock()

    def has_room(self, now: float | None = None) -> bool:
        """Return True when a guest may start one more live run right now."""
        with self._lock:
            return self._count(_clock(now)) < self._max_runs

    def try_start(self, now: float | None = None) -> bool:
        """Count one live run if the budget allows it.

        Returns:
            True when the run was counted, False when the budget is used up.
        """
        now = _clock(now)
        with self._lock:
            if self._count(now) >= self._max_runs:
                return False
            self._started.append(now)
            return True

    def give_back(self) -> None:
        """Take the newest counted run off the count again.

        Used when a run stopped before any AI call was made, so that files
        which cannot be analysed do not use up the budget of other guests.
        """
        with self._lock:
            if self._started:
                self._started.pop()

    def _count(self, now: float) -> int:
        """Forget the runs that started more than one window ago and count the rest."""
        while self._started and now - self._started[0] >= self._window_seconds:
            self._started.popleft()
        return len(self._started)


def _clock(now: float | None) -> float:
    """Return ``now``, or the current time when ``now`` is None.

    A monotonic clock only moves forward, so a change of the system time
    cannot empty or freeze the budget.
    """
    return time.monotonic() if now is None else now
