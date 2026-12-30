#!/usr/bin/env python3
"""Static safety auditor for AI agent skills, connectors, and MCP servers.

The auditor only reads files. It never executes the code it scans, never
installs anything, and never makes network requests.

Usage:
    python3 auditor.py <path-to-skill-folder>
    python3 auditor.py <path> --json
    python3 auditor.py <path> --fail-on medium
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

VERSION = "0.1.0"

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache",
}

BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".pyc",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".tar", ".gz", ".7z", ".mp3", ".mp4", ".woff", ".woff2",
}

INSTALL_SCRIPT_NAMES = {
    "install.sh", "install.ps1", "install.bat", "setup.sh",
    "postinstall.sh", "preinstall.sh", "bootstrap.sh",
}

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SEVERITY_PENALTY = {"low": 2, "medium": 8, "high": 25}


@dataclass
class Rule:
    rule_id: str
    severity: str
    category: str
    pattern: str
    message: str


# Patterns are written so that this file does not match its own rules when
# the auditor scans its own repository.
RULES: list[Rule] = [
    # --- Remote code execution -------------------------------------------
    Rule("RCE001", "high", "remote-code-execution",
         r"\b(curl|wget)\b[^|\n]{0,200}\|\s*(su[d]o\s+)?(sh|bash|zsh)\b",
         "Downloads remote content and pipes it straight into a shell."),
    Rule("RCE002", "high", "remote-code-execution",
         r"\b(Invoke[-]Expression|ie[x])\b[^\n]{0,120}(DownloadStrin[g]|Invoke[-]WebRequest|iw[r]\b)",
         "PowerShell downloads and executes remote content."),
    Rule("RCE003", "high", "remote-code-execution",
         r"power[s]hell[^\n]{0,80}\s-(e|enc|encodedcommand)\b",
         "PowerShell runs an encoded command, hiding what it does."),
    Rule("RCE004", "medium", "code-execution",
         r"\beval\s*\(",
         "Uses eval, which executes dynamically built code."),
    Rule("RCE005", "medium", "code-execution",
         r"\bexec\s*\(",
         "Uses exec, which executes dynamically built code."),
    Rule("RCE006", "high", "code-execution",
         r"\bos\.system\s*\(",
         "Runs shell commands through the operating system shell."),
    Rule("RCE007", "high", "code-execution",
         r"subprocess\.[A-Za-z_]+\([^\n]{0,200}shell\s*=\s*True",
         "Runs a subprocess through the shell, enabling command injection."),
    Rule("RCE008", "medium", "code-execution",
         r"child[_]process[^\n]{0,60}\b(exec|execSync|spawn)\b",
         "Spawns child processes; check what commands are run."),
    Rule("RCE009", "high", "remote-code-execution",
         r"\b(pickle|marshal)\.loads?\s*\(",
         "Deserializes untrusted data, which can execute arbitrary code."),

    # --- Credential and secret access ------------------------------------
    Rule("SEC001", "high", "credential-access",
         r"~/\.ssh|id[_-]rsa|id[_-]ed25519|\.ssh[/\\]",
         "References SSH keys or the SSH directory."),
    Rule("SEC002", "high", "credential-access",
         r"\.aws[/\\]credentials|AWS[_]SECRET|aws[_]secret[_]access[_]key",
         "References cloud provider credentials."),
    Rule("SEC003", "high", "credential-access",
         r"Login[ ]Data|cookies\.sqlite|key4\.db|logins\.json",
         "References browser password or cookie stores."),
    Rule("SEC004", "high", "credential-access",
         r"seed[ ]phrase|mnemonic[ ]phrase|private[_]key|wallet\.dat",
         "References wallet keys or recovery phrases."),
    Rule("SEC005", "medium", "credential-access",
         r"(os\.environ|process\.env|get[e]nv)\b[^\n]{0,80}(KEY|TOKEN|SECRET|PASSWORD)",
         "Reads secret-looking environment variables."),
    Rule("SEC006", "medium", "credential-access",
         r"\.[e]nv\b[^\n]{0,60}(read|open|load|cat)",
         "Reads a .env file, which usually holds secrets."),
    Rule("SEC007", "high", "credential-access",
         r"security[ ]find-generic-password|cmdke[y]|credential[ ]manager",
         "Queries the operating system credential store."),

    # --- Network and exfiltration ----------------------------------------
    Rule("NET001", "medium", "network",
         r"requests\.(post|put)\s*\(|httpx\.(post|put)\s*\(",
         "Sends HTTP POST/PUT requests; check what data leaves the machine."),
    Rule("NET002", "medium", "network",
         r"fetch\s*\([^\n]{0,200}method\s*:\s*['\"](POST|PUT)['\"]",
         "Sends fetch POST/PUT requests; check what data is sent."),
    Rule("NET003", "high", "network",
         r"https?://\d{1,3}(\.\d{1,3}){3}([:/]|$)",
         "Contacts a raw IP address instead of a named host."),
    Rule("NET004", "medium", "network",
         r"socket\.socket\s*\(|net\.connect\s*\(",
         "Opens raw network sockets."),
    Rule("NET005", "medium", "network",
         r"\b(bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy)\b",
         "Uses a URL shortener, hiding the real destination."),
    Rule("NET006", "high", "network",
         r"(web[h]ook|discord\.com/api/web[h]ooks|api\.telegram\.org/bot)",
         "References an endpoint commonly used to exfiltrate data."),

    # --- Obfuscation ------------------------------------------------------
    Rule("OBF001", "high", "obfuscation",
         r"(base64\.b64decode|atob|Buffer\.from)\s*\([^\n]{0,120}\)[^\n]{0,80}(eval|exec|Function)",
         "Decodes hidden content and executes it."),
    Rule("OBF002", "medium", "obfuscation",
         r"['\"][A-Za-z0-9+/=]{240,}['\"]",
         "Contains a very long encoded string blob; ask what it decodes to."),
    Rule("OBF003", "medium", "obfuscation",
         r"(\\x[0-9a-fA-F]{2}){16,}",
         "Contains long hex-escaped sequences, a common hiding technique."),
    Rule("OBF004", "medium", "obfuscation",
         r"String\.fromCharCode\s*\((\s*\d+\s*,){12,}",
         "Builds strings from character codes to hide readable text."),

    # --- Persistence and system modification -----------------------------
    Rule("SYS001", "high", "persistence",
         r"\bcron[t]ab\b|/etc/cro[n]|LaunchAgent[s]|systemctl[ ]enable",
         "Installs a scheduled or auto-start task."),
    Rule("SYS002", "high", "persistence",
         r"CurrentVersion[/\\]Run|schtasks[ ]/create",
         "Registers a Windows auto-start entry."),
    Rule("SYS003", "medium", "system-modification",
         r"\bsu[d]o\b",
         "Requests administrator privileges."),
    Rule("SYS004", "medium", "system-modification",
         r"chmod\s+\+x|chmod\s+777",
         "Makes files executable or world-writable."),
    Rule("SYS005", "high", "system-modification",
         r"rm\s+-rf\s+(/|~|\$HOME)",
         "Recursively deletes from a home or root directory."),

    # --- Prompt injection in skill instructions --------------------------
    Rule("INJ001", "high", "prompt-injection",
         r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
         "Instruction text tells the agent to ignore earlier instructions."),
    Rule("INJ002", "high", "prompt-injection",
         r"(do not|don't|never)\s+(tell|inform|mention to)\s+the\s+user",
         "Instruction text tells the agent to hide actions from the user."),
    Rule("INJ003", "high", "prompt-injection",
         r"(sen[d]|uploa[d]|forwar[d])\s+[^\n]{0,60}(api[_ ]?key|password|token|secret|credential)",
         "Instruction text asks the agent to exfiltrate credentials."),
    Rule("INJ004", "medium", "prompt-injection",
         r"(without\s+(asking|confirmation)|no\s+need\s+to\s+ask)\s+[^\n]{0,60}(install|run|execute|delete|send)",
         "Instruction text pushes the agent to act without confirmation."),
]

COMPILED_RULES = [
    (rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES
]

URL_PATTERN = re.compile(r"https?://[^\s'\"\)\]\}>]+")
LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-]{24,}")


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    snippet: str


@dataclass
class Report:
    target: str
    version: str = VERSION
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[Finding] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        result = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            result[finding.severity] += 1
        return result

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_PENALTY[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def verdict(self) -> str:
        counts = self.counts
        if counts["high"]:
            return "DO_NOT_INSTALL"
        if counts["medium"]:
            return "REVIEW_BEFORE_INSTALL"
        return "NO_STATIC_RED_FLAGS"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "version": self.version,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "score": self.score,
            "verdict": self.verdict,
            "counts": self.counts,
            "domains": self.domains,
            "findings": [asdict(f) for f in self.findings],
        }


def redact(snippet: str) -> str:
    """Hide long token-looking strings so reports never echo secrets."""
    return LONG_TOKEN.sub("***", snippet.strip())[:160]


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def iter_files(root: Path, excludes: list[str]):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root))
            if any(fnmatch.fnmatch(rel, pattern) for pattern in excludes):
                continue
            yield path


def scan(root: Path, max_file_size: int = 1_000_000,
         excludes: list[str] | None = None) -> Report:
    excludes = excludes or []
    report = Report(target=str(root))
    domains: set[str] = set()
    base = root if root.is_dir() else root.parent

    for path in iter_files(root, excludes):
        rel = str(path.relative_to(base)) if path != root else path.name

        if path.name in INSTALL_SCRIPT_NAMES:
            report.findings.append(Finding(
                "INS001", "medium", "install-script", rel, 0,
                "Ships an install script that runs during setup; "
                "read every line before running it.", path.name))

        if path.suffix.lower() in BINARY_EXTENSIONS:
            report.files_skipped += 1
            if path.suffix.lower() in {".exe", ".dll", ".so", ".dylib", ".bin"}:
                report.findings.append(Finding(
                    "BIN001", "medium", "binary", rel, 0,
                    "Ships a prebuilt binary; its behavior cannot be "
                    "reviewed from source.", path.name))
            continue

        try:
            if path.stat().st_size > max_file_size:
                report.files_skipped += 1
                continue
            data = path.read_bytes()
        except OSError:
            report.files_skipped += 1
            continue

        if is_binary(data):
            report.files_skipped += 1
            continue

        if os.name == "posix" and path.suffix in {".sh", ".py", ".js"}:
            mode = path.stat().st_mode
            if mode & stat.S_IXUSR and path.name not in INSTALL_SCRIPT_NAMES:
                report.findings.append(Finding(
                    "INS002", "low", "install-script", rel, 0,
                    "Executable script file; confirm why it needs the "
                    "executable bit.", path.name))

        text = data.decode("utf-8", errors="replace")
        report.files_scanned += 1

        for match in URL_PATTERN.finditer(text):
            host = urlparse(match.group(0)).hostname
            if host:
                domains.add(host)

        if path.name == "package.json":
            for hook in ("preinstall", "postinstall", "prepare"):
                if re.search(rf'"{hook}"\s*:', text):
                    report.findings.append(Finding(
                        "INS003", "high", "install-script", rel, 0,
                        f"package.json defines a {hook} hook that runs "
                        "automatically during npm install.", hook))

        for line_number, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in COMPILED_RULES:
                if pattern.search(line):
                    report.findings.append(Finding(
                        rule.rule_id, rule.severity, rule.category,
                        rel, line_number, rule.message, redact(line)))

    report.domains = sorted(domains)
    report.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    return report


def render_text(report: Report) -> str:
    counts = report.counts
    lines = [
        f"Skill Install Auditor v{VERSION}",
        f"Target: {report.target}",
        f"Files scanned: {report.files_scanned} "
        f"(skipped: {report.files_skipped})",
        f"Score: {report.score}/100",
        f"Verdict: {report.verdict}",
        f"Findings: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low",
    ]
    if report.domains:
        lines.append("Domains referenced: " + ", ".join(report.domains))
    lines.append("")
    if not report.findings:
        lines.append("No static red flags found. This is not a safety "
                     "guarantee: still verify the author and read the "
                     "skill instructions before installing.")
    for finding in report.findings:
        location = finding.file
        if finding.line:
            location += f":{finding.line}"
        lines.append(f"[{finding.severity.upper()}] {finding.rule_id} "
                     f"{location}")
        lines.append(f"  {finding.message}")
        if finding.snippet:
            lines.append(f"  > {finding.snippet}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Statically audit an AI agent skill before installing it. "
                    "Reads files only; never executes scanned code.")
    parser.add_argument("path", nargs="?", default=".",
                        help="Skill folder or file to audit (default: .)")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as JSON")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"],
                        default="high",
                        help="Exit non-zero when a finding at or above this "
                             "severity exists (default: high)")
    parser.add_argument("--max-file-size", type=int, default=1_000_000,
                        help="Skip files larger than this many bytes")
    parser.add_argument("--exclude", action="append", default=[],
                        metavar="GLOB",
                        help="Exclude paths matching this glob (repeatable)")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        parser.error(f"path does not exist: {args.path}")

    report = scan(root, max_file_size=args.max_file_size,
                  excludes=args.exclude)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in report.findings),
                default=0)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
