# PhenoGuard

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)
![Coverage 99.5%](https://img.shields.io/badge/coverage-99.5%25-brightgreen.svg)
![Mypy Strict](https://img.shields.io/badge/mypy-strict-blue.svg)
![Ruff](https://img.shields.io/badge/lint-ruff-purple.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)

**Zero-dependency pre-execution security interceptor, thread-safe spend-cap guard, and redacted JSONL audit logger for AI agents.**

PhenoGuard wraps autonomous AI agent tools with sub-millisecond guardrails so a hallucinating or prompt-injected agent cannot exfiltrate `.env` secrets, execute destructive shell/SQL commands, or burn through API budgets in infinite retry loops.

---

## Architecture

```text
Agent Tool Call
      │
      ▼
┌─────────────────────────────────────────┐
│ 1. SecurityInterceptor (Pre-Execution)  │ ──▶ Blocks .env/SSH/keys, URL-encoded & null-byte
│    inspect_path / command / secrets     │     traversal, rm -rf, DROP TABLE, force push
└───────────────────┬─────────────────────┘
                    │ ALLOW
                    ▼
┌─────────────────────────────────────────┐
│ 2. BudgetGuard (Thread-Safe Lock)       │ ──▶ Enforces hard USD cap, max tool calls,
│    check_and_record                     │     and consecutive retry-loop circuit breaker
└───────────────────┬─────────────────────┘
                    │ ALLOW
                    ▼
┌─────────────────────────────────────────┐
│ 3. AuditLogger (Pre-Execution Write)    │ ──▶ Appends secret-redacted JSONL record
└───────────────────┬─────────────────────┘
                    │
                    ▼
           [ Execute Tool ]
                    │
                    ▼
┌─────────────────────────────────────────┐
│ 4. Post-Execution Output Scan           │ ──▶ Blocks & redacts leaked API keys in return value
└─────────────────────────────────────────┘
```

---

## Key Capabilities

* **Pre-Execution Path & Evasion Hardening:** Blocks access to `.env*`, SSH keys (`id_rsa`, `.ssh`), `.aws`, `.git/config`, and `*.pem/*.key/*.p12` files, plus custom regex patterns. Defends against standard `..`, URL-encoded (`%2e%2e%2f`), and null-byte (`\x00`) path traversal.
* **Command & SQL Guardrails:** Intercepts destructive shell commands (`rm -rf`, `curl | sh`, `mkfs`, `dd`), force pushes (`git push --force`), and destructive SQL (`DROP TABLE`, `TRUNCATE`, unscoped `DELETE FROM`).
* **Thread-Safe Budget & Loop Breaker:** Uses `threading.Lock` to prevent parallel agent calls from racing past hard USD spend limits, total call caps, or consecutive identical retry loops.
* **Bidirectional Secret Redaction:** Scans tool inputs and outputs for OpenAI-style keys (`sk-...`), GitHub PATs (`ghp_...`), AWS keys (`AKIA...`), Google API keys (`AIza...`), and generic secret assignments, replacing leaks with `[REDACTED_SECRET]` in JSONL audit logs.
* **Zero Runtime Dependencies:** Built strictly on the Python standard library (`>=3.10`).

---

## Quickstart

### Install Locally

```bash
git clone https://github.com/rahulcodes-ai/phenoguard.git
cd phenoguard
pip install -e .
```

### Run the Live CLI Demo

```bash
phenoguard-demo
```

### Protect Any Agent Tool

```python
from phenoguard.budget import BudgetExceededError
from phenoguard.guard import PhenoGuard, SecurityViolationError

guard = PhenoGuard(
    max_spend_usd=2.00,
    max_total_calls=25,
    max_identical_repeats=3,
    log_file="phenoguard_audit.jsonl",
)


@guard.protect(mode="command", estimated_cost_usd=0.05)
def run_shell(cmd: str) -> str:
    return f"Executed: {cmd}"


@guard.protect(mode="path", estimated_cost_usd=0.01)
def read_file(filepath: str) -> str:
    return f"Read: {filepath}"


# Allowed call
print(run_shell("git status"))

# Blocked before execution
try:
    read_file("%2e%2e%2f.env.production")
except SecurityViolationError as err:
    print(f"Blocked: {err}")
```

---

## Local Latency Benchmarks

Measured locally over **10,000 iterations** (500 warmup runs) using `python benchmarks/bench.py`:

| Operation | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `inspect_command (attack)` | 5.80 µs | 9.20 µs | 25.20 µs | 125,275 ops/sec |
| `inspect_secrets (scan)` | 7.40 µs | 17.70 µs | 67.80 µs | 66,406 ops/sec |
| `budget.check_and_record` | 17.40 µs | 40.10 µs | 179.40 µs | 18,501 ops/sec |
| `inspect_path (safe)` | 22.70 µs | 37.60 µs | 84.40 µs | 36,169 ops/sec |
| `inspect_path (evasion)` | 26.50 µs | 57.60 µs | 93.20 µs | 28,250 ops/sec |
| `inspect_command (safe)` | 61.40 µs | 99.80 µs | 211.90 µs | 12,888 ops/sec |

---

## Development & Quality Gates

CI enforces formatting/linting (`ruff`), strict static typing (`mypy --strict`), and a **95%+ test coverage gate** across Python 3.10, 3.11, and 3.12.

```bash
pip install -e ".[dev]"
python -m ruff check phenoguard tests benchmarks
python -m mypy --strict phenoguard
python -m pytest -v --cov=phenoguard --cov-report=term-missing --cov-fail-under=95
```

---

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions and the supported threat model.

## License

MIT License — see [LICENSE](LICENSE) for details.