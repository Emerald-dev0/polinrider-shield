"""Portable paths, real binary resolution, subprocess helper, config, and .shieldignore parsing."""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence

WRAPPER_MARKERS = (
    b"polinrider-shield wrapper",
    b"PolinRider Shield wrapper",
)
HOOK_MARKER = "# Managed by polinrider-shield"
RULE_NAME = "Shield: no force-pushes"
DEFAULT_MAX_FILE_BYTES = 2_000_000
DEFAULT_WATCHDOG_MINUTES = 15


def home_dir() -> Path:
    return Path.home()


def shield_home() -> Path:
    override = os.environ.get("POLINRIDER_SHIELD_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return home_dir() / ".shield"


def hooks_dir() -> Path:
    return shield_home() / "hooks"


def alerts_log() -> Path:
    return shield_home() / "alerts.log"


def config_path() -> Path:
    return shield_home() / "config.json"


def custom_iocs_path() -> Path:
    return shield_home() / "custom-iocs.json"


def bin_dir() -> Path:
    override = os.environ.get("POLINRIDER_SHIELD_BIN_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if os_name() == "windows":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "polinrider-shield" / "bin"
    return home_dir() / ".local" / "bin"


def _handle_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        func(path)
    except OSError:
        pass


def rmtree_safe(path: str | Path) -> None:
    """Remove a directory tree, clearing read-only attributes (needed for Git objects on Windows)."""
    p = Path(path)
    if not p.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(p, onexc=_handle_remove_readonly)
    else:
        shutil.rmtree(p, onerror=_handle_remove_readonly)


@contextlib.contextmanager
def safe_tempdir(prefix: str = "polinrider-") -> Iterator[str]:
    """Temporary directory context manager that cleanly removes read-only Git files on Windows."""
    path = tempfile.mkdtemp(prefix=prefix)
    try:
        yield path
    finally:
        rmtree_safe(path)


def os_name() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows":
        return "windows"
    return "linux"


def is_wrapper_file(path: Path) -> bool:
    """Return True if `path` is a polinrider-shield PATH wrapper script."""
    try:
        if not path.is_file():
            return False
        with path.open("rb") as fh:
            head = fh.read(512)
        return any(marker in head for marker in WRAPPER_MARKERS)
    except OSError:
        return False


def find_real_binary(name: str) -> str:
    """Find the real executable for `name` on PATH, skipping any shield wrapper."""
    candidates: list[str] = []
    path_env = os.environ.get("PATH", "")
    exts = [""]
    if os.name == "nt":
        pathext = os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";")
        exts = [e.lower() for e in pathext if e] + [""]

    seen_real: set[str] = set()
    for directory in path_env.split(os.pathsep):
        if not directory:
            continue
        for ext in exts:
            candidate = Path(directory) / (name if name.lower().endswith(ext) else name + ext)
            if not candidate.exists() or not os.access(candidate, os.X_OK):
                continue
            try:
                resolved = str(candidate.resolve())
            except OSError:
                resolved = str(candidate)
            if resolved in seen_real:
                continue
            seen_real.add(resolved)
            if is_wrapper_file(candidate):
                continue
            candidates.append(str(candidate))

    if candidates:
        return candidates[0]

    # Standard fallbacks if PATH is minimal (e.g., systemd / launchd / cron / Task Scheduler)
    if os_name() == "windows":
        prog = os.environ.get("ProgramFiles", r"C:\Program Files")
        prog86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local_app = os.environ.get("LOCALAPPDATA", "")
        fallbacks: dict[str, list[str]] = {
            "git": [
                os.path.join(prog, "Git", "cmd", "git.exe"),
                os.path.join(prog, "Git", "bin", "git.exe"),
                os.path.join(prog86, "Git", "cmd", "git.exe"),
                os.path.join(local_app, "Programs", "Git", "cmd", "git.exe") if local_app else "",
            ],
            "gh": [
                os.path.join(prog, "GitHub CLI", "gh.exe"),
                os.path.join(local_app, "Programs", "GitHub CLI", "gh.exe") if local_app else "",
            ],
        }
    else:
        fallbacks = {
            "git": [
                "/opt/homebrew/bin/git",
                "/usr/local/bin/git",
                "/usr/bin/git",
                "/run/current-system/sw/bin/git",
            ],
            "gh": [
                "/opt/homebrew/bin/gh",
                "/usr/local/bin/gh",
                "/usr/bin/gh",
                "/run/current-system/sw/bin/gh",
            ],
        }
    for fb in fallbacks.get(name, []):
        if not fb:
            continue
        p = Path(fb)
        if p.exists() and os.access(p, os.X_OK) and not is_wrapper_file(p):
            return fb

    return name


def shield_cli_command() -> list[str]:
    """Return the most portable command vector to invoke polinrider-shield."""
    exe = shutil.which("polinrider-shield")
    if exe and not is_wrapper_file(Path(exe)):
        return [exe]
    return [sys.executable, "-m", "polinrider_shield"]


def run_cmd(
    *cmd: str,
    cwd: str | Path | None = None,
    stdin: bytes | None = None,
    ok: bool = True,
    raw: bool = False,
    non_interactive: bool = True,
    timeout: float | None = None,
) -> Any:
    """Execute a subprocess, routing `git`/`gh` to real binaries with SHIELD_BYPASS=1."""
    if not cmd:
        raise ValueError("run_cmd requires at least one argument")
    argv = list(cmd)
    if argv[0] in ("git", "gh"):
        argv[0] = find_real_binary(argv[0])

    env = {**os.environ, "SHIELD_BYPASS": "1"}
    if non_interactive:
        env["GIT_TERMINAL_PROMPT"] = "0"

    extra_kwargs: dict[str, Any] = {}
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        extra_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            input=stdin,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            **extra_kwargs,
        )
    except FileNotFoundError as exc:
        if ok:
            raise RuntimeError(f"{argv[0]}: executable not found") from exc
        return subprocess.CompletedProcess(argv, 127, b"", str(exc).encode())
    except subprocess.TimeoutExpired as exc:
        if ok:
            raise RuntimeError(f"{' '.join(argv[:3])}: timed out after {timeout}s") from exc
        return subprocess.CompletedProcess(argv, 124, b"", b"command timed out")

    if ok and proc.returncode != 0:
        err = proc.stderr.decode(errors="replace").strip()[:300]
        raise RuntimeError(f"{' '.join(argv[:3])}: {err or f'exit status {proc.returncode}'}")
    if ok:
        return proc.stdout if raw else proc.stdout.decode(errors="replace").strip()
    return proc


@dataclass
class ShieldConfig:
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    watchdog_interval_minutes: int = DEFAULT_WATCHDOG_MINUTES
    watchdog_scan_extensions: bool = True
    desktop_notifications: bool = True
    intercept_commands: tuple[str, ...] = ("clone", "pull", "merge", "checkout", "switch")
    extra_ioc_files: tuple[str, ...] = ()

    @classmethod
    def load(cls, path: Path | None = None) -> ShieldConfig:
        cfg_file = path or config_path()
        if not cfg_file.is_file():
            return cls()
        try:
            raw = json.loads(cfg_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        intercept = raw.get("intercept_commands", cls.intercept_commands)
        if not isinstance(intercept, list):
            intercept = list(cls.intercept_commands)
        extra_iocs = raw.get("extra_ioc_files", [])
        if not isinstance(extra_iocs, list):
            extra_iocs = []
        return cls(
            max_file_bytes=int(raw.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)),
            watchdog_interval_minutes=max(1, int(raw.get("watchdog_interval_minutes", DEFAULT_WATCHDOG_MINUTES))),
            watchdog_scan_extensions=bool(raw.get("watchdog_scan_extensions", True)),
            desktop_notifications=bool(raw.get("desktop_notifications", True)),
            intercept_commands=tuple(str(c) for c in intercept),
            extra_ioc_files=tuple(str(p) for p in extra_iocs),
        )

    def save(self, path: Path | None = None) -> Path:
        cfg_file = path or config_path()
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "max_file_bytes": self.max_file_bytes,
            "watchdog_interval_minutes": self.watchdog_interval_minutes,
            "watchdog_scan_extensions": self.watchdog_scan_extensions,
            "desktop_notifications": self.desktop_notifications,
            "intercept_commands": list(self.intercept_commands),
            "extra_ioc_files": list(self.extra_ioc_files),
        }
        cfg_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return cfg_file


def normalize_rel_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


@dataclass
class IgnoreRules:
    """Matcher for `.shieldignore` entries (`path/glob` or `RULE-ID:path/glob`)."""

    entries: list[tuple[str | None, str]] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> IgnoreRules:
        if not path.is_file():
            return cls()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return cls()
        return cls.from_text(text, source=str(path))

    @classmethod
    def from_text(cls, text: str, *, source: str | None = None) -> IgnoreRules:
        from .rules import RULES

        entries: list[tuple[str | None, str]] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            rule_id: str | None = None
            pattern = line
            if ":" in line:
                maybe_rule, maybe_pat = line.split(":", 1)
                maybe_rule = maybe_rule.strip()
                upper_rule = maybe_rule.upper()
                looks_like_rule = (
                    maybe_rule
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*", maybe_rule)
                    and (any(ch.isdigit() for ch in maybe_rule) or "-" in maybe_rule)
                )
                if looks_like_rule:
                    if upper_rule not in RULES:
                        print(
                            f"WARNING: {source or '.shieldignore'}:{line_no}: unknown rule ID {maybe_rule!r}; entry ignored",
                            file=sys.stderr,
                        )
                        continue
                    rule_id = upper_rule
                    pattern = maybe_pat.strip()
                    if not pattern:
                        print(
                            f"WARNING: {source or '.shieldignore'}:{line_no}: rule-scoped entry {maybe_rule!r} has no path pattern; entry ignored",
                            file=sys.stderr,
                        )
                        continue
            pattern = normalize_rel_path(pattern)
            if pattern:
                entries.append((rule_id, pattern))
        return cls(entries=entries)

    def merge(self, other: IgnoreRules) -> IgnoreRules:
        return IgnoreRules(entries=list(self.entries) + list(other.entries))

    def is_ignored(self, rel_path: str, rule_id: str | None = None) -> bool:
        norm = normalize_rel_path(rel_path)
        base = norm.rsplit("/", 1)[-1]
        for entry_rule, pattern in self.entries:
            if entry_rule is not None:
                if rule_id is None or entry_rule != rule_id.upper():
                    continue
            if fnmatch.fnmatch(norm, pattern) or fnmatch.fnmatch(base, pattern):
                return True
            if pattern.endswith("/") and (norm.startswith(pattern) or f"/{pattern}" in f"/{norm}"):
                return True
            if "/" in pattern and fnmatch.fnmatch(norm, f"*/{pattern}"):
                return True
        return False


def load_ignore_rules(root: Path | None = None, extra_files: Sequence[Path] = ()) -> IgnoreRules:
    rules = IgnoreRules()
    global_ignore = shield_home() / "shieldignore"
    if global_ignore.is_file():
        rules = rules.merge(IgnoreRules.from_file(global_ignore))
    if root is not None:
        local_ignore = root / ".shieldignore"
        if local_ignore.is_file():
            rules = rules.merge(IgnoreRules.from_file(local_ignore))
    for path in extra_files:
        rules = rules.merge(IgnoreRules.from_file(path))
    return rules
