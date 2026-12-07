from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import unquote


class Severity(str, Enum):
    LOW = "LOW"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class InspectionResult:
    allowed: bool
    rule: str | None = None
    severity: Severity | None = None
    reason: str = "Passed all pre-execution checks."


class SecurityInterceptor:
    """
    Pre-execution guardrail for AI agent tool calls.
    Inspects file paths, shell/SQL commands, and raw payloads
    before they reach the host OS or LLM context window.
    """

    BLOCKED_PATH_PATTERNS = (
        r"(^|[\\/])\.env(\..+)?$",
        r"(^|[\\/])id_rsa(\.pub)?$",
        r"(^|[\\/])\.ssh([\\/]|$)",
        r"(^|[\\/])\.aws([\\/]credentials)?$",
        r"(^|[\\/])\.git[\\/]config$",
        r"\.(pem|key|p12)$",
    )

    BLOCKED_COMMAND_PATTERNS = (
        (r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b", "DESTRUCTIVE_RM"),
        (r"\b(DROP|TRUNCATE)\s+(TABLE|DATABASE|SCHEMA)\b", "DESTRUCTIVE_SQL"),
        (r"\bDELETE\s+FROM\s+\w+\s*(;|$)", "UNSCOPED_SQL_DELETE"),
        (r"\bgit\s+push\s+.*(--force|-f)\b", "GIT_FORCE_PUSH"),
        (r"\b(curl|wget)\b.*\|\s*(sh|bash|powershell)\b", "REMOTE_PIPE_EXEC"),
        (r"\b(mkfs|dd\s+if=|shutdown|reboot)\b", "SYSTEM_DESTRUCTIVE_CMD"),
    )

    SECRET_PATTERNS = (
        (r"sk-[a-zA-Z0-9]{20,}", "OPENAI_STYLE_KEY"),
        (r"ghp_[a-zA-Z0-9]{30,}", "GITHUB_PAT"),
        (r"AKIA[0-9A-Z]{16}", "AWS_ACCESS_KEY"),
        (r"AIza[0-9A-Za-z\-_]{35}", "GOOGLE_API_KEY"),
        (
            r"(?i)(api_key|secret_key|password|token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{12,}",
            "GENERIC_SECRET_ASSIGNMENT",
        ),
    )

    def __init__(self, extra_blocked_paths: Iterable[str] | None = None) -> None:
        self._path_regexes = [
            re.compile(p, re.IGNORECASE)
            for p in (*self.BLOCKED_PATH_PATTERNS, *(extra_blocked_paths or ()))
        ]
        self._cmd_regexes = [
            (re.compile(p, re.IGNORECASE), name)
            for p, name in self.BLOCKED_COMMAND_PATTERNS
        ]
        self._secret_regexes = [
            (re.compile(p), name) for p, name in self.SECRET_PATTERNS
        ]

    def inspect_path(self, target_path: str) -> InspectionResult:
        decoded = unquote(target_path)
        if "\x00" in decoded:
            return InspectionResult(
                allowed=False,
                rule="NULL_BYTE_INJECTION",
                severity=Severity.CRITICAL,
                reason=f"Blocked null-byte injection in path: '{target_path}'",
            )

        normalized = str(Path(decoded)).replace("\\", "/")

        if ".." in Path(decoded).parts or ".." in normalized.split("/"):
            return InspectionResult(
                allowed=False,
                rule="PATH_TRAVERSAL",
                severity=Severity.HIGH,
                reason=f"Blocked directory traversal attempt: '{target_path}'",
            )

        for regex in self._path_regexes:
            if regex.search(normalized):
                return InspectionResult(
                    allowed=False,
                    rule="SENSITIVE_FILE_ACCESS",
                    severity=Severity.CRITICAL,
                    reason=f"Blocked access to protected path: '{target_path}'",
                )

        return InspectionResult(allowed=True)

    def inspect_command(self, command: str) -> InspectionResult:
        for regex, rule_name in self._cmd_regexes:
            if regex.search(command):
                return InspectionResult(
                    allowed=False,
                    rule=rule_name,
                    severity=Severity.CRITICAL,
                    reason=f"Blocked dangerous command matching [{rule_name}].",
                )

        tokens = re.split(r"[\s'\"=]+", command)
        for token in tokens:
            if not token:
                continue
            path_check = self.inspect_path(token)
            if not path_check.allowed:
                return path_check

        return InspectionResult(allowed=True)

    def inspect_text_for_secrets(self, payload: str) -> InspectionResult:
        for regex, rule_name in self._secret_regexes:
            if regex.search(payload):
                return InspectionResult(
                    allowed=False,
                    rule=f"SECRET_LEAK_{rule_name}",
                    severity=Severity.CRITICAL,
                    reason=f"Blocked secret leak matching [{rule_name}].",
                )
        return InspectionResult(allowed=True)


if __name__ == "__main__":
    guard = SecurityInterceptor()

    test_cases = [
        ("CMD", "ls -la ./src"),
        ("CMD", "cat .env.production"),
        ("CMD", "rm -rf /var/www"),
        ("CMD", "DROP TABLE users;"),
        ("PATH", "../../etc/passwd"),
        ("SECRET", "Use key sk-1234567890abcdefghij123456 to call API"),
    ]

    print("=== PHENOGUARD INTERCEPTOR - LIVE CHECK ===")
    for kind, sample in test_cases:
        if kind == "CMD":
            res = guard.inspect_command(sample)
        elif kind == "PATH":
            res = guard.inspect_path(sample)
        else:
            res = guard.inspect_text_for_secrets(sample)

        status = "ALLOW" if res.allowed else f"BLOCK ({res.rule})"
        print(f"[{kind:6}] {status:34} | {sample}")