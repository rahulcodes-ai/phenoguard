from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from phenoguard.audit import AuditLogger
from phenoguard.budget import BudgetGuard
from phenoguard.cli import run_demo
from phenoguard.interceptor import SecurityInterceptor


class TestEvasionHardening:
    def setup_method(self) -> None:
        self.interceptor = SecurityInterceptor(
            extra_blocked_paths=[r"secrets\.json$"]
        )

    @pytest.mark.parametrize(
        "payload",
        [
            "%2e%2e%2fetc/passwd",
            "%2e%2e/%2e%2e/windows/win.ini",
            "safe.txt\x00.env",
            "config/secrets.json",
        ],
    )
    def test_blocks_evasion_and_custom_paths(self, payload: str) -> None:
        result = self.interceptor.inspect_path(payload)
        assert not result.allowed

    def test_allows_safe_text_without_secrets(self) -> None:
        result = self.interceptor.inspect_text_for_secrets(
            "Hello world, no secrets here."
        )
        assert result.allowed


class TestBudgetConcurrencyAndEdgeCases:
    def test_rejects_invalid_budget_and_negative_cost(self) -> None:
        with pytest.raises(ValueError, match="positive"):
            BudgetGuard(max_spend_usd=0)

        guard = BudgetGuard(max_spend_usd=1.0)
        with pytest.raises(ValueError, match="negative"):
            guard.check_and_record("tool", "arg", estimated_cost_usd=-0.1)

    def test_enforces_max_total_calls_and_reset(self) -> None:
        guard = BudgetGuard(
            max_spend_usd=10.0,
            max_total_calls=2,
            max_identical_repeats=5,
        )
        assert guard.check_and_record("t", "a", 0.1).allowed
        assert guard.check_and_record("t", "b", 0.1).allowed
        blocked = guard.check_and_record("t", "c", 0.1)
        assert not blocked.allowed
        assert "Max tool calls" in blocked.reason

        guard.reset()
        assert guard.spent_usd == 0.0
        assert guard.total_calls == 0
        assert guard.check_and_record("t", "a", 0.1).allowed

    def test_thread_safe_spend_cap_under_parallel_load(self) -> None:
        guard = BudgetGuard(
            max_spend_usd=1.00,
            max_total_calls=100,
            max_identical_repeats=100,
        )

        def worker(idx: int) -> bool:
            status = guard.check_and_record(
                "parallel_tool", f"req-{idx}", estimated_cost_usd=0.10
            )
            return status.allowed

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(worker, range(25)))

        assert sum(results) == 10
        assert guard.spent_usd == pytest.approx(1.00)


class TestAuditAndCLI:
    def test_audit_records_extra_metadata_and_redacts(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(str(log_file))
        entry = logger.record(
            tool_name="fetch",
            action_input="token=sk-1234567890abcdefghij123456",
            decision="BLOCK",
            rule="SECRET",
            reason="Found sk-1234567890abcdefghij123456",
            cost_usd=0.05,
            extra={"env": "ci"},
        )
        assert "[REDACTED_SECRET]" in entry["input"]
        assert entry["extra"] == {"env": "ci"}
        assert log_file.exists()

    def test_cli_demo_runs_cleanly_in_isolated_dir(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        run_demo()
        captured = capsys.readouterr().out
        assert "PHENOGUARD" in captured
        assert (tmp_path / "demo_audit.jsonl").exists()