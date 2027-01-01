"""Structured detection rules for PolinRider / TasksJacker / BeaverTail supply-chain malware."""

from __future__ import annotations

import json
import re
from typing import Iterable

from .config import IgnoreRules, normalize_rel_path
from .iocs import IOCBundle
from .models import Finding, RuleMeta, Severity

# File-type classifications
JS_TS_EXTS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".vue", ".svelte", ".astro")
SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".ps1", ".cmd", ".bat", ".py")
FONT_EXTS = (".woff", ".woff2", ".ttf", ".otf", ".eot", ".lkf", ".lfk", ".fml")
LOCKFILES = (
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
DECOY_NAMES = ("init", "ini", "ing")

MINIFIED_RE = re.compile(r"(?:\.min|\.bundle|-min)\.(?:[cm]?js|ts)$", re.I)

EXECUTED_CONFIG_RE = re.compile(
    r"(?:^|/)(?:"
    r"(?:next|tailwind|postcss|eslint|vite|vitest|babel|tsup|rollup|webpack|astro|svelte|nuxt|jest|metro|craco)\.config\.(?:[cm]?js|[cm]?ts)"
    r"|\.eslintrc(?:\.(?:js|cjs|json|ya?ml))?"
    r"|babel\.config\.json"
    r"|turbo\.json"
    r")$",
    re.I,
)

GITHUB_WORKFLOW_RE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.I)
REPO_HOOK_RE = re.compile(r"(?:^|/)(?:\.husky|\.githooks)/[^/]+$")
CURSOR_FILE_RE = re.compile(r"(?:^|/)\.cursor(?:/[^/]+|rules)$", re.I)
DEVCONTAINER_RE = re.compile(r"(?:^|/)\.devcontainer(?:/[^/]+)?/devcontainer\.json$", re.I)

# Strict per-extension container magic headers for real fonts (plus Git LFS pointer).
GIT_LFS_MAGIC = b"version https://git-lfs"
FONT_MAGIC_BY_EXT: dict[str, tuple[bytes, ...]] = {
    ".woff2": (b"wOF2", GIT_LFS_MAGIC),
    ".woff": (b"wOFF", GIT_LFS_MAGIC),
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"ttcf", GIT_LFS_MAGIC),
    ".otf": (b"OTTO", b"\x00\x01\x00\x00", b"ttcf", GIT_LFS_MAGIC),
    ".eot": (b"LP", GIT_LFS_MAGIC),  # EOT has LP magic at offset 34; handled specially below
    ".lkf": (GIT_LFS_MAGIC,),
    ".lfk": (GIT_LFS_MAGIC,),
    ".fml": (GIT_LFS_MAGIC,),
}
ANY_FONT_MAGIC = (b"wOFF", b"wOF2", b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf", GIT_LFS_MAGIC)

# Detection regexes (fragmented where needed so this module never triggers itself).
HIDDEN_PAD_RE = re.compile(
    rb"[ \t]{100,}[^\s].{0,400}?(?:eval|Function|require|atob|global|globalThis|fromCharCode|charCodeAt|Buffer|function\*)\b"
)
CONFIG_TAIL_PAD_RE = re.compile(rb"[ \t]{80,}\S")
CODE_WORDS_RE = re.compile(rb"\b(?:eval|require|function|global|globalThis|atob|Buffer|child_process)\b")
AUTORUN_CMD_RE = re.compile(
    rb"\b(?:node|npm|npx|yarn|pnpm|bun|deno|tsx|ts-node|curl|wget|powershell|pwsh|cmd|bash|sh|python3?|osascript)\b",
    re.I,
)
VSCODE_AUTO_TASKS_RE = re.compile(rb'"task\.allow' + rb'AutomaticTasks"\s*:\s*(?:true|"on")')
VSCODE_NODE_OPTS_RE = re.compile(rb'"NODE_OPTIONS"\s*:\s*"[^"]*(?:--require|-r|--import)[^"]*"')
VSCODE_FOLDER_OPEN_TOKEN = b"folder" + b"Open"
VSCODE_RUN_ON_RE = re.compile(rb'"run' + rb'On"\s*:\s*"folder' + rb'Open"')

BAD_PKG_LOADER_RE = re.compile(
    rb'"\s*node\s+(?:(?:\./)?(?:init|ini|ing|api\.js)|(?:\./)?\.vscode/|(?:\./)?(?:public/|src/|assets/)?fonts/)[^"]*"'
)
BAD_PKG_LOADER_CMD_RE = re.compile(
    r"\bnode\s+(?:\./)?(?:init|ini|ing|api\.js|\.vscode/|(?:public/|src/|assets/)?fonts/)(?:\b|/|\"|'|\s|$)"
)
LIFECYCLE_SCRIPT_KEYS = frozenset({
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "prestart",
    "start",
    "dev",
    "build",
})
SUSPICIOUS_SCRIPT_CMD_RE = re.compile(
    r"(?:"
    r"\bnode\s+(?:-e|--eval)\s+.*?(?:atob|fromCharCode|base64|\beval\s*\(|Function\s*\(|child_process|global\.)"
    r"|\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:ba|z)?sh\b"
    r"|\bpowershell(?:\.exe)?\s+[^\n]*(?:-e|-enc|-encodedcommand)\b"
    r")",
    re.I,
)

EVAL_DECODE_RE = re.compile(
    rb"(?:\beval\s*\(|\bnew\s+Function\s*\()[^\n]{0,240}"
    rb"(?:\batob\s*\(|Buffer\s*\.\s*from\s*\([^\n]{0,120}['\"]base64['\"]|String\s*\.\s*fromCharCode\s*\()"
)
GLOBAL_LOADER_RE = re.compile(
    rb"\bglobal(?:This)?\s*\.\s*(?:require|module|__dirname|__filename)\s*="
)
ESM_CREATE_REQUIRE_IMPORT_RE = re.compile(
    r"""\bimport\s*\{[^}]*\bcreateRequire\b[^}]*\}\s*from\s*['"](?:node:)?module['"]"""
)
ESM_CREATE_REQUIRE_ALIAS_RE = re.compile(
    r"""(?:^|\n)[ \t]*(?:const|let|var)\s+require\s*=\s*createRequire\s*\([^)\n]*\)"""
)
REQUIRE_CALL_RE = re.compile(r"\brequire\s*[(.]")

LONG_BASE64_RE = re.compile(rb"[A-Za-z0-9+/]{400,}={0,2}")
DATA_URI_PREFIX_RE = re.compile(rb"data:(?:image|font|audio|video|application/(?:octet-stream|font|pdf))/[a-z0-9.+-]+;base64,$", re.I)
LONG_LINE_SUSPICIOUS_RE = re.compile(
    rb"(?:\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\(|String\s*\.\s*fromCharCode|charCodeAt|Buffer\s*\.\s*from\s*\(|_0x[0-9a-f]{4,}|_\$_[0-9a-f]{3,}|\bglobal\s*\.|\bconsole\s*\[)"
)
NPMRC_SUSPICIOUS_RE = re.compile(rb"(?:^|\n)\s*(?:onload-script|script-shell)\s*=\s*\S+", re.I)
SHELL_OBFUSCATED_EXEC_RE = re.compile(
    rb"(?:\bnode\s+(?:-e|--eval)\s+[^\n]{0,300}(?:base64|atob|\beval\s*\(|fromCharCode)"
    rb"|\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:ba|z)?sh\b"
    rb"|base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh\b)",
    re.I,
)

# Fragmented literal tokens for PolinRider metadata checks
TEMP_AUTO_PUSH_TOKEN = b"temp_auto" + b"_push.bat"
TEMP_INTERACTIVE_PUSH_TOKEN = b"temp_interactive" + b"_push.bat"
LAST_COMMIT_DATE_TOKEN = b"LAST_COMMIT" + b"_DATE"


RULES: dict[str, RuleMeta] = {
    "PR-001": RuleMeta(
        id="PR-001",
        name="PolinRider / BeaverTail payload signature",
        category="signature",
        severity=Severity.CRITICAL,
        description="Matches known PolinRider, TasksJacker, or BeaverTail obfuscated payloads, campaign tags, or C2 bootstrapper domains.",
        remediation="Do NOT open in an editor or run npm/node. Inspect diff, clean infected commits, audit machine with `polinrider-shield machine`, and rotate secrets.",
    ),
    "PR-002": RuleMeta(
        id="PR-002",
        name="PolinRider propagation metadata",
        category="signature",
        severity=Severity.CRITICAL,
        description="Detects PolinRider's branch_structure.json propagation metadata or .gitignore entries concealing spreading scripts.",
        remediation="Remove the propagation artifacts immediately and inspect recent git history for injected commits.",
    ),
    "PR-003": RuleMeta(
        id="PR-003",
        name="PolinRider spreading batch script",
        category="signature",
        severity=Severity.CRITICAL,
        description="Detects Windows batch scripts used by PolinRider to auto-commit and force-push across branches.",
        remediation="Delete the script without executing it and check remote branches for unauthorized pushes.",
    ),
    "PR-004": RuleMeta(
        id="PR-004",
        name="Off-screen horizontal whitespace padding",
        category="obfuscation",
        severity=Severity.HIGH,
        description="Detects code hidden far off-screen behind 80-100+ spaces/tabs (a signature PolinRider diff-hiding technique).",
        remediation="Inspect the full line length in raw text (e.g., `wc -L` or hex view); remove appended malicious tail.",
    ),
    "PR-005": RuleMeta(
        id="PR-005",
        name="Dynamic execution of decoded payload",
        category="obfuscation",
        severity=Severity.HIGH,
        description="Detects `eval(...)` or `new Function(...)` executing a base64 or char-code decoded string.",
        remediation="Review the decoded payload in an isolated sandbox without running it; remove if unauthorized.",
    ),
    "PR-006": RuleMeta(
        id="PR-006",
        name="Unused CommonJS createRequire preamble in ES module",
        category="obfuscation",
        severity=Severity.HIGH,
        description="Detects an ES module importing `createRequire` and declaring `const require = createRequire(...)` without ever calling `require` — often left behind after partial PolinRider cleanup.",
        remediation="Remove the unused `createRequire` import and alias, and audit git history for previously appended payloads.",
    ),
    "PR-007": RuleMeta(
        id="PR-007",
        name="Global module loader hijack",
        category="obfuscation",
        severity=Severity.HIGH,
        description="Detects writes to `global.require`, `global.module`, `global.__dirname`, or `global.__filename` used by injected loaders.",
        remediation="Inspect why the file mutates global loader bindings and remove unauthorized code.",
    ),
    "PR-008": RuleMeta(
        id="PR-008",
        name="Abnormally long obfuscated source line",
        category="obfuscation",
        severity=Severity.HIGH,
        description="Detects single-line appended payloads (>1500 chars) containing obfuscation, inline decoders, or large non-media base64 blobs.",
        remediation="Inspect the end of the flagged line. If it is a legitimate embedded asset, allowlist it explicitly in `.shieldignore` with `PR-008:<path>`.",
    ),
    "VSC-001": RuleMeta(
        id="VSC-001",
        name="VS Code automatic folderOpen task execution",
        category="ide",
        severity=Severity.CRITICAL,
        description="Detects `.vscode/tasks.json` configured with `runOn: folderOpen` invoking a shell or runtime command (TasksJacker vector).",
        remediation="Do NOT open this workspace in VS Code/Cursor. Remove the malicious task from `.vscode/tasks.json`.",
    ),
    "VSC-002": RuleMeta(
        id="VSC-002",
        name="VS Code unsafe workspace automation settings",
        category="ide",
        severity=Severity.HIGH,
        description="Detects `.vscode/settings.json` enabling automatic tasks or injecting `NODE_OPTIONS` into integrated terminals.",
        remediation="Remove `task.allowAutomaticTasks` or malicious `NODE_OPTIONS` overrides from `.vscode/settings.json`.",
    ),
    "VSC-003": RuleMeta(
        id="VSC-003",
        name="Malicious DevContainer / Cursor workspace config",
        category="ide",
        severity=Severity.HIGH,
        description="Detects obfuscated code execution or curl-pipe-shell payloads inside `.devcontainer` or `.cursor` workspace files.",
        remediation="Inspect and clean the workspace configuration before opening in an editor or container.",
    ),
    "NPM-001": RuleMeta(
        id="NPM-001",
        name="Known malicious npm package",
        category="supply-chain",
        severity=Severity.CRITICAL,
        description="Detects known malicious packages associated with PolinRider / Contagious Interview campaigns in manifests or lockfiles.",
        remediation="Remove the package, delete `node_modules`, reinstall with `npm ci --ignore-scripts`, and audit the machine.",
    ),
    "NPM-002": RuleMeta(
        id="NPM-002",
        name="Malicious package.json script or hidden loader",
        category="supply-chain",
        severity=Severity.CRITICAL,
        description="Detects `package.json` scripts launching hidden decoy loaders (e.g. `node init`, `.vscode/`, `fonts/`) or obfuscated lifecycle commands.",
        remediation="Do NOT run `npm install` or package scripts. Inspect `package.json` and remove the malicious script entry.",
    ),
    "NPM-003": RuleMeta(
        id="NPM-003",
        name="Suspicious package manager rc hook",
        category="supply-chain",
        severity=Severity.HIGH,
        description="Detects `.npmrc` or `.yarnrc.yml` configuring `onload-script` or custom `script-shell` execution.",
        remediation="Remove unauthorized `onload-script` or `script-shell` directives from `.npmrc`.",
    ),
    "AST-001": RuleMeta(
        id="AST-001",
        name="Executable code masquerading as font or decoy asset",
        category="masquerade",
        severity=Severity.CRITICAL,
        description="Detects font files (`.woff`, `.woff2`, `.ttf`, `.otf`, `.lkf`, etc.) with invalid container magic containing JS code, or decoy `init`/`ini`/`ing` payload files.",
        remediation="Delete the fake asset file and check `package.json` or build configs for whatever invokes it.",
    ),
    "GIT-001": RuleMeta(
        id="GIT-001",
        name="Malicious repository hook or CI workflow",
        category="git",
        severity=Severity.HIGH,
        description="Detects PolinRider payloads, off-screen padding, or obfuscated execution inside `.husky/`, `.githooks/`, or `.github/workflows/`.",
        remediation="Inspect the hook or workflow file before committing, pulling, or running CI.",
    ),
    "EXT-001": RuleMeta(
        id="EXT-001",
        name="Malicious or tampered VS Code / editor extension",
        category="extension",
        severity=Severity.CRITICAL,
        description="Detects PolinRider / BeaverTail signatures, C2 hosts, off-screen padded injections, or rogue sideloaded extensions inside VS Code, Cursor, Windsurf, VSCodium, or compatible editors.",
        remediation="Close the editor, quarantine/remove the extension via `polinrider-shield clean --machine --apply`, audit all repos opened with that editor, and rotate credentials.",
    ),
    "EXT-002": RuleMeta(
        id="EXT-002",
        name="Malicious or sideloaded Chrome / Chromium browser extension",
        category="extension",
        severity=Severity.CRITICAL,
        description="Detects PolinRider / BeaverTail payloads, C2 hosts, off-screen injections, or hidden unpacked/sideloaded extensions (`--load-extension` / Preferences path) in Chrome, Chromium, Brave, Edge, Vivaldi, Opera, or Arc.",
        remediation="Close the browser, quarantine/remove the extension via `polinrider-shield clean --machine --apply`, inspect browser shortcuts for `--load-extension`, and rotate passwords/sessions/wallet keys.",
    ),
}


def all_rules() -> list[RuleMeta]:
    return [RULES[k] for k in sorted(RULES)]


def _line_of_offset(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, max(0, offset)) + 1


def _make_finding(
    path: str,
    rule_id: str,
    reason: str,
    *,
    line: int | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        path=path,
        rule_id=meta.id,
        rule_name=meta.name,
        severity=meta.severity,
        reason=reason,
        remediation=meta.remediation,
        line=line,
    )


def worth_reading(rel_path: str) -> bool:
    """Return True if a repository-relative POSIX path should be inspected by the rule engine."""
    norm = normalize_rel_path(rel_path)
    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]

    if name.endswith(JS_TS_EXTS + FONT_EXTS + SCRIPT_EXTS):
        return True
    if name in LOCKFILES + DECOY_NAMES + (".gitignore", "branch_structure.json", ".npmrc", ".yarnrc.yml", ".yarnrc"):
        return True
    if lower.endswith(".vscode/tasks.json") or lower.endswith(".vscode/settings.json"):
        return True
    if EXECUTED_CONFIG_RE.search(norm):
        return True
    if GITHUB_WORKFLOW_RE.search(norm) or REPO_HOOK_RE.search(norm):
        return True
    if CURSOR_FILE_RE.search(norm) or DEVCONTAINER_RE.search(norm):
        return True
    return False


def _font_has_valid_magic(ext: str, data: bytes) -> bool:
    if data.startswith(GIT_LFS_MAGIC):
        return True
    if ext == ".eot":
        # Embedded OpenType has 'LP' (0x4C 0x50) at byte offset 34.
        return len(data) >= 36 and data[34:36] == b"LP"
    expected = FONT_MAGIC_BY_EXT.get(ext, ANY_FONT_MAGIC)
    return data.startswith(expected)


def _check_package_json_scripts(path: str, data: bytes, iocs: IOCBundle) -> list[Finding]:
    findings: list[Finding] = []
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        parsed = None
    if not isinstance(parsed, dict):
        # Not a parseable manifest: fall back to whole-file matching so hidden loaders are still reported.
        match = BAD_PKG_LOADER_RE.search(data)
        if match:
            findings.append(
                _make_finding(
                    path,
                    "NPM-002",
                    "package.json script launches a hidden loader file",
                    line=_line_of_offset(data, match.start()),
                )
            )
        return findings

    # Only `scripts` values are executed by npm. Matching the whole file would also flag
    # ordinary string fields such as "description", so loader checks run per script value.
    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    for script_name, cmd in scripts.items():
        if not isinstance(cmd, str):
            continue
        cmd_bytes = cmd.encode("utf-8", errors="replace")
        # Check C2 domains/IPs or known payload markers in any script
        if iocs.bad_domain_regex.search(cmd_bytes) or any(ip.encode() in cmd_bytes for ip in iocs.c2_ips):
            findings.append(
                _make_finding(
                    path,
                    "NPM-002",
                    f"package.json script '{script_name}' references a known malicious C2 host",
                    line=_find_json_key_line(data, script_name),
                )
            )
            continue
        # BAD_PKG_LOADER_RE expects a quoted command start, so match against the JSON-encoded value.
        if BAD_PKG_LOADER_CMD_RE.search(cmd) or BAD_PKG_LOADER_RE.search(json.dumps(cmd).encode("utf-8")):
            findings.append(
                _make_finding(
                    path,
                    "NPM-002",
                    f"package.json script '{script_name}' launches a hidden loader file",
                    line=_find_json_key_line(data, script_name),
                )
            )
            continue
        if script_name in LIFECYCLE_SCRIPT_KEYS and SUSPICIOUS_SCRIPT_CMD_RE.search(cmd):
            findings.append(
                _make_finding(
                    path,
                    "NPM-002",
                    f"package.json lifecycle script '{script_name}' runs an obfuscated or remote-piped command",
                    line=_find_json_key_line(data, script_name),
                )
            )
    return findings


def _find_json_key_line(data: bytes, key: str) -> int | None:
    needle = f'"{key}"'.encode("utf-8")
    idx = data.find(needle)
    if idx < 0:
        return None
    return _line_of_offset(data, idx)


def _check_long_obfuscated_lines(path: str, data: bytes) -> Finding | None:
    if MINIFIED_RE.search(path):
        return None
    lines = data.split(b"\n")
    for idx, line in enumerate(lines, start=1):
        if len(line) <= 1500:
            continue
        # Look for large base64 blobs that aren't standard media data URIs.
        b64_match = LONG_BASE64_RE.search(line)
        if b64_match:
            prefix = line[max(0, b64_match.start() - 80) : b64_match.start()]
            if not DATA_URI_PREFIX_RE.search(prefix):
                return _make_finding(
                    path,
                    "PR-008",
                    f"abnormally long source line ({len(line)} chars) containing a large non-media base64 blob",
                    line=idx,
                )
        if LONG_LINE_SUSPICIOUS_RE.search(line):
            return _make_finding(
                path,
                "PR-008",
                f"abnormally long source line ({len(line)} chars) containing obfuscated or dynamic execution code",
                line=idx,
            )
    return None


def _fast_hidden_pad(data: bytes) -> re.Match[bytes] | None:
    if b"        " not in data and b"\t" not in data:
        return None
    return HIDDEN_PAD_RE.search(data)


def analyze_file(
    rel_path: str,
    data: bytes,
    iocs: IOCBundle,
    ignore: IgnoreRules | None = None,
) -> list[Finding]:
    """Run all applicable rules against a file's bytes and return non-ignored findings."""
    norm = normalize_rel_path(rel_path)
    if ignore and ignore.is_ignored(norm, None):
        return []

    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]
    findings: list[Finding] = []

    # 1. Exact metadata / propagation artifacts
    if name == ".gitignore":
        for token in (TEMP_AUTO_PUSH_TOKEN, TEMP_INTERACTIVE_PUSH_TOKEN):
            pos = data.find(token)
            if pos >= 0:
                findings.append(
                    _make_finding(norm, "PR-002", "hides PolinRider spreading scripts in .gitignore", line=_line_of_offset(data, pos))
                )
                break
        return _filter_ignored(findings, norm, ignore)

    if name == "branch_structure.json":
        findings.append(_make_finding(norm, "PR-002", "PolinRider branch propagation metadata file", line=1))
        return _filter_ignored(findings, norm, ignore)

    if name.endswith(".bat"):
        if name in (TEMP_AUTO_PUSH_TOKEN.decode(), TEMP_INTERACTIVE_PUSH_TOKEN.decode()):
            findings.append(_make_finding(norm, "PR-003", "PolinRider Windows auto-push spreading script", line=1))
        else:
            pos = data.find(LAST_COMMIT_DATE_TOKEN)
            if pos >= 0:
                findings.append(
                    _make_finding(norm, "PR-003", "batch script contains PolinRider propagation marker", line=_line_of_offset(data, pos))
                )
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        return _filter_ignored(findings, norm, ignore)

    # 2. IDE / Workspace auto-execution vectors
    if lower.endswith(".vscode/tasks.json"):
        run_on = VSCODE_RUN_ON_RE.search(data)
        has_folder_open = run_on is not None or VSCODE_FOLDER_OPEN_TOKEN in data
        if has_folder_open and AUTORUN_CMD_RE.search(data):
            offset = run_on.start() if run_on else data.find(VSCODE_FOLDER_OPEN_TOKEN)
            findings.append(
                _make_finding(
                    norm,
                    "VSC-001",
                    "runs a command automatically when the folder is opened in VS Code",
                    line=_line_of_offset(data, offset),
                )
            )
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        return _filter_ignored(findings, norm, ignore)

    if lower.endswith(".vscode/settings.json"):
        auto = VSCODE_AUTO_TASKS_RE.search(data)
        if auto:
            findings.append(
                _make_finding(norm, "VSC-002", "forces VS Code automatic tasks on", line=_line_of_offset(data, auto.start()))
            )
        node_opt = VSCODE_NODE_OPTS_RE.search(data)
        if node_opt:
            findings.append(
                _make_finding(
                    norm,
                    "VSC-002",
                    "injects NODE_OPTIONS preload into VS Code integrated terminals",
                    line=_line_of_offset(data, node_opt.start()),
                )
            )
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        return _filter_ignored(findings, norm, ignore)

    if DEVCONTAINER_RE.search(norm) or CURSOR_FILE_RE.search(norm):
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        sh_match = SHELL_OBFUSCATED_EXEC_RE.search(data)
        if sh_match:
            findings.append(
                _make_finding(
                    norm,
                    "VSC-003",
                    "workspace config contains obfuscated or remote-piped command execution",
                    line=_line_of_offset(data, sh_match.start()),
                )
            )
        return _filter_ignored(findings, norm, ignore)

    # 3. Package manager manifests, lockfiles, and rc files
    if name in LOCKFILES:
        pkg_match = iocs.bad_package_regex.search(data)
        if pkg_match:
            pkg_name = pkg_match.group().decode(errors="replace")
            findings.append(
                _make_finding(
                    norm,
                    "NPM-001",
                    f"references known malicious package '{pkg_name}'",
                    line=_line_of_offset(data, pkg_match.start()),
                )
            )
        if name == "package.json":
            findings.extend(_check_package_json_scripts(norm, data, iocs))
            sig = iocs.match_payload(data)
            if sig:
                findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        return _filter_ignored(findings, norm, ignore)

    if name in (".npmrc", ".yarnrc", ".yarnrc.yml"):
        rc_match = NPMRC_SUSPICIOUS_RE.search(data)
        if rc_match:
            findings.append(
                _make_finding(
                    norm,
                    "NPM-003",
                    "configures suspicious package manager onload-script or script-shell hook",
                    line=_line_of_offset(data, rc_match.start()),
                )
            )
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        return _filter_ignored(findings, norm, ignore)

    # 4. Fake font files (masquerading JS payloads)
    for ext in FONT_EXTS:
        if name.endswith(ext):
            if not _font_has_valid_magic(ext, data):
                code_hit = CODE_WORDS_RE.search(data)
                sig_hit = iocs.match_payload(data)
                if sig_hit:
                    findings.append(
                        _make_finding(
                            norm,
                            "AST-001",
                            f"PolinRider payload masquerading as a {ext} font file",
                            line=_line_of_offset(data, sig_hit.start()),
                        )
                    )
                elif code_hit:
                    findings.append(
                        _make_finding(
                            norm,
                            "AST-001",
                            f"executable code pretending to be a {ext} font (invalid container header)",
                            line=_line_of_offset(data, code_hit.start()),
                        )
                    )
            return _filter_ignored(findings, norm, ignore)

    # 5. Repo hooks & GitHub Actions workflows
    if REPO_HOOK_RE.search(norm) or GITHUB_WORKFLOW_RE.search(norm):
        sig = iocs.match_payload(data)
        if sig:
            findings.append(_make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start())))
        pad = _fast_hidden_pad(data)
        if pad:
            findings.append(
                _make_finding(norm, "GIT-001", "has obfuscated code hidden off-screen inside hook/workflow", line=_line_of_offset(data, pad.start()))
            )
        sh_hit = SHELL_OBFUSCATED_EXEC_RE.search(data)
        if sh_hit:
            findings.append(
                _make_finding(norm, "GIT-001", "runs obfuscated node -e or piped remote script in hook/workflow", line=_line_of_offset(data, sh_hit.start()))
            )
        return _filter_ignored(findings, norm, ignore)

    # 6. Signature check across all source/script/decoy files
    sig = iocs.match_payload(data)
    if sig:
        findings.append(
            _make_finding(norm, "PR-001", "contains PolinRider payload signature", line=_line_of_offset(data, sig.start()))
        )

    # Decoy extensionless files (`init`, `ini`, `ing`)
    if name in DECOY_NAMES:
        pad = _fast_hidden_pad(data)
        if pad:
            findings.append(
                _make_finding(norm, "AST-001", "decoy loader file contains hidden off-screen code", line=_line_of_offset(data, pad.start()))
            )
        elif not findings and EVAL_DECODE_RE.search(data):
            ev = EVAL_DECODE_RE.search(data)
            assert ev is not None
            findings.append(
                _make_finding(norm, "AST-001", "decoy loader file dynamically executes decoded payload", line=_line_of_offset(data, ev.start()))
            )
        return _filter_ignored(findings, norm, ignore)

    # 7. JS/TS/config shape & obfuscation rules
    is_js_ts = name.endswith(JS_TS_EXTS)
    is_exec_config = bool(EXECUTED_CONFIG_RE.search(norm))
    if is_js_ts or is_exec_config:
        pad = _fast_hidden_pad(data)
        if pad:
            findings.append(
                _make_finding(norm, "PR-004", "has obfuscated code hidden far off-screen to the right", line=_line_of_offset(data, pad.start()))
            )
        elif is_exec_config:
            cfg_pad = CONFIG_TAIL_PAD_RE.search(data)
            if cfg_pad:
                findings.append(
                    _make_finding(
                        norm,
                        "PR-004",
                        "executed build config has long whitespace padding followed by trailing code",
                        line=_line_of_offset(data, cfg_pad.start()),
                    )
                )

        if not MINIFIED_RE.search(norm):
            ev_dec = EVAL_DECODE_RE.search(data) if (b"eval" in data or b"Function" in data) else None
            if ev_dec:
                findings.append(
                    _make_finding(
                        norm,
                        "PR-005",
                        "dynamically executes a base64 or char-code decoded string",
                        line=_line_of_offset(data, ev_dec.start()),
                    )
                )

            glob_hit = GLOBAL_LOADER_RE.search(data) if b"global" in data else None
            if glob_hit:
                findings.append(
                    _make_finding(
                        norm,
                        "PR-007",
                        "overwrites global CommonJS loader binding (global.require/module/__dirname)",
                        line=_line_of_offset(data, glob_hit.start()),
                    )
                )

            # Unused CommonJS createRequire preamble spliced into an ES module
            if b"createRequire" in data:
                text = data.decode("utf-8", errors="replace")
                if ESM_CREATE_REQUIRE_IMPORT_RE.search(text):
                    alias_match = ESM_CREATE_REQUIRE_ALIAS_RE.search(text)
                    if alias_match:
                        stripped = ESM_CREATE_REQUIRE_ALIAS_RE.sub("", text)
                        if not REQUIRE_CALL_RE.search(stripped):
                            line_no = text.count("\n", 0, alias_match.start()) + 1
                            if text[alias_match.start() : alias_match.start() + 1] == "\n":
                                line_no += 1
                            findings.append(
                                _make_finding(
                                    norm,
                                    "PR-006",
                                    "installs a CommonJS createRequire shim that nothing calls (PolinRider preamble shape)",
                                    line=line_no,
                                )
                            )

            long_finding = _check_long_obfuscated_lines(norm, data)
            if long_finding is not None:
                findings.append(long_finding)

    elif name.endswith((".sh", ".bash", ".zsh", ".ps1", ".cmd")):
        pad = _fast_hidden_pad(data)
        if pad:
            findings.append(
                _make_finding(norm, "PR-004", "script has obfuscated code hidden far off-screen", line=_line_of_offset(data, pad.start()))
            )

    return _filter_ignored(findings, norm, ignore)


def _filter_ignored(findings: Iterable[Finding], rel_path: str, ignore: IgnoreRules | None) -> list[Finding]:
    dedup: list[Finding] = []
    seen: set[tuple[str, str, int | None]] = set()
    for f in findings:
        if ignore and ignore.is_ignored(rel_path, f.rule_id):
            continue
        key = (f.path, f.rule_id, f.line)
        if key not in seen:
            seen.add(key)
            dedup.append(f)
    return dedup
