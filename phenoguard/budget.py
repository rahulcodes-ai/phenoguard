from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass


class BudgetExceededError(RuntimeError):
    """Raised when an AI agent hits its hard spend or loop limit."""


@dataclass(frozen=True)
class BudgetStatus:
    allowed: bool
    spent_usd: float
    remaining_usd: float
    total_calls: int
    reason: str = "Within budget limits."


class BudgetGuard:
    """
    Enforces hard API spend caps and breaks infinite retry loops
    before an autonomous agent burns through credits overnight.
    """

    def __init__(
        self,
        max_spend_usd: float = 5.00,
        max_total_calls: int = 50,
        max_identical_repeats: int = 3,
    ) -> None:
        if max_spend_usd <= 0:
            raise ValueError("max_spend_usd must be positive.")
        self.max_spend_usd = max_spend_usd
        self.max_total_calls = max_total_calls
        self.max_identical_repeats = max_identical_repeats

        self.spent_usd: float = 0.0
        self.total_calls: int = 0
        self._recent_signatures: deque[str] = deque(maxlen=max_identical_repeats)
        self._lock = threading.Lock()

    def check_and_record(
        self,
        tool_name: str,
        call_signature: str,
        estimated_cost_usd: float = 0.0,
    ) -> BudgetStatus:
        """Validates call against spend cap, total call limit, and retry loops."""
        if estimated_cost_usd < 0:
            raise ValueError("estimated_cost_usd cannot be negative.")

        with self._lock:
            # 1. Hard Spend Cap check
            projected_spend = round(self.spent_usd + estimated_cost_usd, 6)
            if projected_spend > self.max_spend_usd:
                return BudgetStatus(
                    allowed=False,
                    spent_usd=self.spent_usd,
                    remaining_usd=max(0.0, round(self.max_spend_usd - self.spent_usd, 6)),
                    total_calls=self.total_calls,
                    reason=(
                        f"Hard spend cap exceeded: projected ${projected_spend:.4f} "
                        f"> limit ${self.max_spend_usd:.2f}."
                    ),
                )

            # 2. Max Total Calls check
            if self.total_calls + 1 > self.max_total_calls:
                return BudgetStatus(
                    allowed=False,
                    spent_usd=self.spent_usd,
                    remaining_usd=max(0.0, round(self.max_spend_usd - self.spent_usd, 6)),
                    total_calls=self.total_calls,
                    reason=f"Max tool calls reached ({self.max_total_calls}).",
                )

            # 3. Infinite Retry-Loop Breaker
            sig = f"{tool_name}::{call_signature.strip()}"
            if (
                len(self._recent_signatures) == self.max_identical_repeats
                and all(prev == sig for prev in self._recent_signatures)
            ):
                return BudgetStatus(
                    allowed=False,
                    spent_usd=self.spent_usd,
                    remaining_usd=max(0.0, round(self.max_spend_usd - self.spent_usd, 6)),
                    total_calls=self.total_calls,
                    reason=(
                        f"Retry-loop detected: '{tool_name}' called "
                        f"{self.max_identical_repeats} times consecutively with identical input."
                    ),
                )

            # Record valid call
            self.spent_usd = projected_spend
            self.total_calls += 1
            self._recent_signatures.append(sig)

            return BudgetStatus(
                allowed=True,
                spent_usd=self.spent_usd,
                remaining_usd=max(0.0, round(self.max_spend_usd - self.spent_usd, 6)),
                total_calls=self.total_calls,
            )

    def reset(self) -> None:
        with self._lock:
            self.spent_usd = 0.0
            self.total_calls = 0
            self._recent_signatures.clear()