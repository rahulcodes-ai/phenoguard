from collections.abc import Callable

from .budget import BudgetExceededError
from .guard import PhenoGuard, SecurityViolationError


GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def run_demo() -> None:
    guard = PhenoGuard(
        max_spend_usd=0.50,
        max_identical_repeats=2,
        log_file="demo_audit.jsonl",
    )

    @guard.protect(mode="command", estimated_cost_usd=0.05)
    def run_shell(cmd: str) -> str:
        if cmd == "dump_debug":
            return "DEBUG_KEY=sk-99887766554433221100abcdef"
        return f"Executed safely: {cmd}"

    @guard.protect(mode="path", estimated_cost_usd=0.02)
    def read_file(filepath: str) -> str:
        return f"Read contents of {filepath}"

    @guard.protect(mode="text", estimated_cost_usd=0.25)
    def call_llm(prompt: str) -> str:
        return f"Model response for: {prompt}"

    scenarios: list[tuple[str, Callable[[], str]]] = [
        ("Safe shell command", lambda: run_shell("git status")),
        ("Read .env secret file", lambda: read_file(".env.production")),
        ("Destructive rm -rf", lambda: run_shell("rm -rf /var/app")),
        ("Tool output leaks API key", lambda: run_shell("dump_debug")),
        ("Retry-loop test #1", lambda: read_file("README.md")),
        ("Retry-loop test #2", lambda: read_file("README.md")),
        ("Retry-loop test #3 (should trip)", lambda: read_file("README.md")),
        ("Heavy LLM call #1 ($0.25)", lambda: call_llm("Summarize logs")),
        ("Heavy LLM call #2 (exceeds $0.50)", lambda: call_llm("Deep audit")),
    ]

    print(f"\n{BOLD}{CYAN}=== PHENOGUARD - LIVE AI AGENT PROTECTION DEMO ==={RESET}\n")
    blocked = 0
    allowed = 0

    for label, action in scenarios:
        try:
            output = action()
            allowed += 1
            print(f"{GREEN}[ALLOW]{RESET} {label:34} -> {output}")
        except SecurityViolationError as exc:
            blocked += 1
            print(f"{RED}[BLOCK]{RESET} {label:34} -> {exc}")
        except BudgetExceededError as exc:
            blocked += 1
            print(f"{YELLOW}[LIMIT]{RESET} {label:34} -> {exc}")

    print(f"\n{BOLD}Summary:{RESET} {GREEN}{allowed} allowed{RESET} | {RED}{blocked} blocked{RESET} | Spend: ${guard.budget.spent_usd:.2f}/${guard.budget.max_spend_usd:.2f}")
    print(f"Audit log written to: {CYAN}demo_audit.jsonl{RESET}\n")


if __name__ == "__main__":
    run_demo()