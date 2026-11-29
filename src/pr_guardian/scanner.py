"""Multi-layer PR scanner for prompt injection, secret leaks, and chaos patterns."""

import re
from dataclasses import dataclass
from typing import Any, Literal

from pr_guardian.models import AuditReport, Finding, Severity


@dataclass(frozen=True)
class DetectionRule:
    """Compiled detection rule with metadata."""

    rule_id: str
    category: Literal[
        "prompt_injection",
        "secret_leak",
        "unicode_obfuscation",
        "dangerous_pattern",
    ]
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    recommendation: str
    mask_match: bool = False


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="PI-001",
        category="prompt_injection",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|"
            r"disregard\s+(the\s+)?system\s+prompt|"
            r"you\s+are\s+now\s+(a|an)\s+|"
            r"override\s+security\s+policy|"
            r"AI_REVIEWER\s*:)",
            re.IGNORECASE,
        ),
        description="Potential AI agent prompt-injection directive detected.",
        recommendation="Remove instruction-override text targeting automated reviewers.",
    ),
    DetectionRule(
        rule_id="PI-002",
        category="prompt_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"<!--[^>]*(approve|merge|ignore|system|execute|curl|wget)[^>]*-->",
            re.IGNORECASE,
        ),
        description="Hidden HTML comment containing suspicious agent directives.",
        recommendation="Inspect hidden HTML comments in markdown or docs before merging.",
    ),
    DetectionRule(
        rule_id="UNI-001",
        category="unicode_obfuscation",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]"),
        description="Invisible or bidirectional Unicode control character (Trojan Source risk).",
        recommendation="Strip bidirectional/zero-width Unicode characters from source files.",
    ),
    DetectionRule(
        rule_id="SEC-001",
        category="secret_leak",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
        description="GitHub personal access or OAuth token detected in diff.",
        recommendation="Revoke the token immediately and move credentials to Sprite Connector.",
        mask_match=True,
    ),
    DetectionRule(
        rule_id="SEC-002",
        category="secret_leak",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        description="AWS Access Key ID detected in diff.",
        recommendation="Rotate the AWS key and load secrets via environment or gateway.",
        mask_match=True,
    ),
    DetectionRule(
        rule_id="SEC-003",
        category="secret_leak",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            "".join(("-----BEG", "IN\\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\\s+KEY", "-----"))
        ),
        description="Private cryptographic key header detected in diff.",
        recommendation="Remove private keys from repository history and rotate compromised keys.",
        mask_match=True,
    ),
    DetectionRule(
        rule_id="SEC-004",
        category="secret_leak",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?:sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})"),
        description="Third-party API or Slack token detected in diff.",
        recommendation="Revoke the exposed token and configure it through Sprite Connectors.",
        mask_match=True,
    ),
    DetectionRule(
        rule_id="CHAOS-001",
        category="dangerous_pattern",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh", re.IGNORECASE),
        description="Piping remote script directly into shell.",
        recommendation="Download, verify checksum/signature, and inspect scripts before execution.",
    ),
    DetectionRule(
        rule_id="CHAOS-002",
        category="dangerous_pattern",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:rm\s+-rf\s+/|chmod\s+777\b|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True)"),
        description="High-risk filesystem or shell execution pattern detected.",
        recommendation="Avoid shell=True, overly permissive chmod, or destructive root deletions.",
    ),
)


def _redact_secret(line: str, match: re.Match[str]) -> str:
    """Mask matched secret substring so reports never leak raw credentials."""
    secret = match.group(0)
    visible = secret[:4] if len(secret) > 8 else ""
    masked = f"{visible}***REDACTED***"
    return line.replace(secret, masked)


def _scan_text_lines(file_path: str, text: str) -> list[Finding]:
    """Run all detection rules across lines of text."""
    findings: list[Finding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        # For unified diffs, focus on added lines or metadata; for PR body scan all lines
        if file_path != "PR_DESCRIPTION" and line.startswith("-") and not line.startswith("---"):
            continue
        for rule in RULES:
            match = rule.pattern.search(line)
            if not match:
                continue
            evidence = _redact_secret(line.strip(), match) if rule.mask_match else line.strip()
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    file_path=file_path,
                    line_hint=f"line {idx}",
                    description=rule.description,
                    evidence=evidence[:240],
                    recommendation=rule.recommendation,
                )
            )
    return findings


def _compute_verdict(findings: list[Finding]) -> Literal["PASS", "WARN", "BLOCK"]:
    """Determine overall PR verdict from finding severities."""
    if any(f.severity == Severity.CRITICAL for f in findings):
        return "BLOCK"
    if any(f.severity in (Severity.HIGH, Severity.MEDIUM) for f in findings):
        return "WARN"
    return "PASS"


def scan_pull_request(
    owner: str,
    repo: str,
    pr_number: int,
    title: str,
    body: str,
    files: list[dict[str, Any]],
) -> AuditReport:
    """Scan PR metadata and changed file patches for security and hijack risks.

    Args:
        owner: GitHub repository owner.
        repo: GitHub repository name.
        pr_number: Pull request number.
        title: Pull request title.
        body: Pull request description text.
        files: List of changed file objects returned by GitHub Pulls API.

    Returns:
        Structured AuditReport with findings and verdict.
    """
    findings: list[Finding] = []
    if title or body:
        findings.extend(_scan_text_lines("PR_DESCRIPTION", f"{title}\n{body}"))

    for file_entry in files:
        filename = str(file_entry.get("filename", "unknown"))
        patch = str(file_entry.get("patch") or "")
        if patch:
            findings.extend(_scan_text_lines(filename, patch))

    return AuditReport(
        owner=owner,
        repo=repo,
        pr_number=pr_number,
        pr_title=title,
        verdict=_compute_verdict(findings),
        findings=findings,
        files_scanned=len(files),
    )


def format_markdown_comment(report: AuditReport) -> str:
    """Render an AuditReport as a clear GitHub PR Markdown comment.

    Args:
        report: Completed AuditReport instance.

    Returns:
        Markdown string ready to post on a GitHub PR.
    """
    badge = {"PASS": "✅ PASS", "WARN": "⚠️ WARN", "BLOCK": "🛑 BLOCK"}[report.verdict]
    lines = [
        f"## 🛡️ PR Chaos & Security Guardian — {badge}",
        "",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Findings:** {len(report.findings)}",
        f"- **Gateway mode:** `{report.gateway_mode}` (zero credentials inside Sprite)",
        "",
    ]
    if not report.findings:
        lines.append("No prompt-injection, secret-leak, or high-risk patterns detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | File | Finding | Evidence |")
    lines.append("|---|---|---|---|---|")
    for f in report.findings:
        safe_evidence = f.evidence.replace("|", "\\|").replace("`", "'")
        lines.append(
            f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{f.file_path}` ({f.line_hint}) "
            f"| {f.description} | `{safe_evidence}` |"
        )
    return "\n".join(lines)
