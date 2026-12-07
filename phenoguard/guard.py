from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import wraps
from typing import Any, TypeVar

from .audit import AuditLogger
from .budget import BudgetExceededError, BudgetGuard
from .interceptor import SecurityInterceptor

F = TypeVar("F", bound=Callable[..., Any])


class SecurityViolationError(PermissionError):
    """Raised when PhenoGuard blocks an unsafe tool call or secret leak."""

    def __init__(self, rule: str, reason: str) -> None:
        self.rule = rule
        self.reason = reason
        super().__init__(f"[{rule}] {reason}")


class PhenoGuard:
    """
    Unified guardrail wrapper for AI agent tools.
    Combines pre-execution security checks, spend/loop caps,
    output secret scanning, and redacted JSONL audit logging.
    """

    def __init__(
        self,
        max_spend_usd: float = 5.00,
        max_total_calls: int = 50,
        max_identical_repeats: int = 3,
        log_file: str = "phenoguard_audit.jsonl",
        extra_blocked_paths: Iterable[str] | None = None,
    ) -> None:
        self.interceptor = SecurityInterceptor(extra_blocked_paths=extra_blocked_paths)
        self.budget = BudgetGuard(
            max_spend_usd=max_spend_usd,
            max_total_calls=max_total_calls,
            max_identical_repeats=max_identical_repeats,
        )
        self.audit = AuditLogger(log_file=log_file)

    def protect(
        self,
        *,
        mode: str = "command",
        estimated_cost_usd: float = 0.0,
        inspect_output: bool = True,
    ) -> Callable[[F], F]:
        """
        Decorator to guard any AI agent tool function.
        mode: 'command' | 'path' | 'text'
        """

        def decorator(func: F) -> F:
            tool_name = func.__name__

            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                raw_parts = [str(a) for a in args] + [
                    f"{k}={v}" for k, v in sorted(kwargs.items())
                ]
                combined_input = " ".join(raw_parts)

                # 1. Pre-execution security check
                if mode == "path":
                    sec = self.interceptor.inspect_path(combined_input)
                elif mode == "text":
                    sec = self.interceptor.inspect_text_for_secrets(combined_input)
                else:
                    sec = self.interceptor.inspect_command(combined_input)
                    if sec.allowed:
                        sec = self.interceptor.inspect_text_for_secrets(combined_input)

                if not sec.allowed:
                    rule = sec.rule or "SECURITY_BLOCK"
                    self.audit.record(
                        tool_name=tool_name,
                        action_input=combined_input,
                        decision="BLOCK",
                        rule=rule,
                        reason=sec.reason,
                        cost_usd=0.0,
                    )
                    raise SecurityViolationError(rule, sec.reason)

                # 2. Budget & retry-loop check
                b_status = self.budget.check_and_record(
                    tool_name=tool_name,
                    call_signature=combined_input,
                    estimated_cost_usd=estimated_cost_usd,
                )
                if not b_status.allowed:
                    self.audit.record(
                        tool_name=tool_name,
                        action_input=combined_input,
                        decision="BLOCK",
                        rule="BUDGET_OR_LOOP_LIMIT",
                        reason=b_status.reason,
                        cost_usd=0.0,
                    )
                    raise BudgetExceededError(b_status.reason)

                # 3. Log BEFORE execution
                self.audit.record(
                    tool_name=tool_name,
                    action_input=combined_input,
                    decision="ALLOW",
                    reason="Passed pre-execution checks.",
                    cost_usd=estimated_cost_usd,
                )

                # 4. Execute tool
                result = func(*args, **kwargs)

                # 5. Post-execution output leak check
                if inspect_output and result is not None:
                    out_check = self.interceptor.inspect_text_for_secrets(str(result))
                    if not out_check.allowed:
                        rule = out_check.rule or "OUTPUT_SECRET_LEAK"
                        self.audit.record(
                            tool_name=tool_name,
                            action_input=combined_input,
                            decision="BLOCK_OUTPUT",
                            rule=rule,
                            reason="Blocked secret leak in tool return value.",
                            cost_usd=estimated_cost_usd,
                        )
                        raise SecurityViolationError(
                            rule, "Tool output contained a sensitive secret and was redacted."
                        )

                return result

            return wrapper  # type: ignore[return-value]

        return decorator