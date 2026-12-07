from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """
    Append-only JSONL audit logger with automatic secret redaction.
    Records every agent tool call BEFORE execution.
    """

    REDACT_PATTERNS = (
        re.compile(r"sk-[a-zA-Z0-9]{20,}"),
        re.compile(r"ghp_[a-zA-Z0-9]{30,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    )

    def __init__(self, log_file: str = "phenoguard_audit.jsonl") -> None:
        self.log_path = Path(log_file)

    @classmethod
    def sanitize(cls, text: str) -> str:
        cleaned = text
        for pattern in cls.REDACT_PATTERNS:
            cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)
        return cleaned

    def record(
        self,
        tool_name: str,
        action_input: str,
        decision: str,
        rule: str | None = None,
        reason: str = "",
        cost_usd: float = 0.0,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name,
            "input": self.sanitize(action_input),
            "decision": decision,
            "rule": rule,
            "reason": self.sanitize(reason),
            "cost_usd": round(cost_usd, 6),
        }
        if extra:
            entry["extra"] = extra

        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

        return entry


if __name__ == "__main__":
    from phenoguard.budget import BudgetGuard

    budget = BudgetGuard(max_spend_usd=1.00, max_identical_repeats=2)
    logger = AuditLogger("demo_audit.jsonl")

    print("=== PHENOGUARD BUDGET & AUDIT - LIVE CHECK ===")
    calls = [
        ("search_docs", "query=fastapi auth", 0.15),
        ("fetch_api", "url=/v1/users", 0.10),
        ("fetch_api", "url=/v1/users", 0.10),
        ("fetch_api", "url=/v1/users", 0.10),  # Should trip retry loop!
        ("heavy_llm", "summarize 500 pages", 0.90),  # Should trip $1.00 cap!
    ]

    for tool, payload, cost in calls:
        status = budget.check_and_record(tool, payload, estimated_cost_usd=cost)
        decision = "ALLOW" if status.allowed else "BLOCK"
        logger.record(tool, payload, decision, reason=status.reason, cost_usd=cost)
        print(f"[{decision:5}] {tool:12} | spent=${status.spent_usd:.2f} | {status.reason}")