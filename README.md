# 🛡️ PhenoGuard

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)
![CI](https://github.com/<rahulcodes-ai>/phenoguard/actions/workflows/ci.yml/badge.svg)

**Zero-dependency pre-execution security interceptor, spend-cap, and redacted audit logger for AI agents.**

Autonomous agents with terminal, file, or API access fail in predictable ways: reading `.env` secrets, running destructive commands (`rm -rf`, `DROP TABLE`), or getting stuck in overnight retry loops. **PhenoGuard** wraps any Python tool function with a single `@guard.protect` decorator to enforce hard boundaries *before* execution.

---

## Architecture

```text
Agent Tool Call
      │
      ▼
[1. SecurityInterceptor] ──▶ Blocks .env, SSH/AWS keys, path traversal, rm -rf, DROP TABLE
      │ (PASS)
      ▼
[2. BudgetGuard]         ──▶ Enforces hard USD spend cap, call limits & retry-loop breaker
      │ (PASS)
      ▼
[3. AuditLogger]         ──▶ Appends redacted JSONL audit entry BEFORE execution
      │
      ▼
[4. Tool Execution]
      │
      ▼
[5. Output Secret Scan]  ──▶ Blocks & redacts leaked API keys in tool return values
```

---

## Quickstart

```bash
pip install -e ".[dev]"
python -m phenoguard.cli
```

### Guard Any Agent Tool in 3 Lines

```python
from phenoguard import PhenoGuard, SecurityViolationError, BudgetExceededError

guard = PhenoGuard(
    max_spend_usd=2.00,
    max_identical_repeats=3,
    log_file="agent_audit.jsonl",
)

@guard.protect(mode="command", estimated_cost_usd=0.05)
def run_shell(cmd: str) -> str:
    return f"Executed: {cmd}"

run_shell("git status")          # ✅ Allowed & logged
run_shell("cat .env.production") # ❌ Raises SecurityViolationError
run_shell("rm -rf /var/app")     # ❌ Raises SecurityViolationError
```

---

## Key Features

* **Pre-Execution Path & Command Inspection:** Blocks `.env*`, SSH/AWS credentials, directory traversal (`../`), destructive shell/SQL commands, and remote pipe execution (`curl ... | bash`).
* **Hard Spend Cap & Retry-Loop Breaker:** Stops runaway agents from burning API credits or repeating identical failing tool calls.
* **Post-Execution Output Redaction:** Scans tool return values so leaked keys (`sk-...`, `ghp_...`, `AKIA...`, `AIza...`) never reach the LLM context window or disk logs.
* **Append-Only JSONL Audit Trail:** Records every `ALLOW`, `BLOCK`, and `BLOCK_OUTPUT` decision with UTC timestamps and automatic secret redaction.
* **Zero Runtime Dependencies:** Built purely on the Python standard library; verified with 19 automated `pytest` cases and GitHub Actions CI.

---

## Running Tests

```bash
python -m pytest -v
```

---

## Security Scope (Defense in Depth)

PhenoGuard is designed as a **Layer 1 application-level guardrail** to catch common agent mistakes, prompt-injection side effects, and runaway loops before they hit the OS or LLM context. In production environments, always pair it with **OS-level sandboxing (Docker / microVM)** and least-privilege credentials.