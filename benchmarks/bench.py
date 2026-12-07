from __future__ import annotations

import time
from collections.abc import Callable

from phenoguard.budget import BudgetGuard
from phenoguard.interceptor import SecurityInterceptor


def run_benchmark(
    label: str, fn: Callable[[], object], iterations: int = 10_000
) -> None:
    for _ in range(500):
        fn()

    samples_ns: list[int] = []
    start_total = time.perf_counter_ns()
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        samples_ns.append(time.perf_counter_ns() - t0)
    total_sec = (time.perf_counter_ns() - start_total) / 1_000_000_000

    samples_ns.sort()
    p50_us = samples_ns[int(iterations * 0.50)] / 1_000
    p95_us = samples_ns[int(iterations * 0.95)] / 1_000
    p99_us = samples_ns[int(iterations * 0.99)] / 1_000
    ops_sec = iterations / total_sec

    print(
        f"{label:26} | p50: {p50_us:6.2f} us | p95: {p95_us:6.2f} us | "
        f"p99: {p99_us:6.2f} us | {ops_sec:10,.0f} ops/sec"
    )


def main() -> None:
    interceptor = SecurityInterceptor()
    budget = BudgetGuard(
        max_spend_usd=1_000_000.0,
        max_total_calls=1_000_000,
        max_identical_repeats=5,
    )
    counter = 0

    def check_budget() -> object:
        nonlocal counter
        counter += 1
        return budget.check_and_record(
            "tool", f"arg-{counter}", estimated_cost_usd=0.001
        )

    print("=== PHENOGUARD LOCAL LATENCY BENCHMARK (10,000 iterations) ===")
    run_benchmark(
        "inspect_path (safe)", lambda: interceptor.inspect_path("src/app/main.py")
    )
    run_benchmark(
        "inspect_path (evasion)",
        lambda: interceptor.inspect_path("%2e%2e%2fetc/passwd"),
    )
    run_benchmark(
        "inspect_command (safe)", lambda: interceptor.inspect_command("git status -s")
    )
    run_benchmark(
        "inspect_command (attack)",
        lambda: interceptor.inspect_command("rm -rf /var/www"),
    )
    run_benchmark(
        "inspect_secrets (scan)",
        lambda: interceptor.inspect_text_for_secrets("Result OK: 200"),
    )
    run_benchmark("budget.check_and_record", check_budget)


if __name__ == "__main__":
    main()