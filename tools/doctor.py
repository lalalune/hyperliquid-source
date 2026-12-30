#!/usr/bin/env python3
"""Read-only research-tool preflight. Never launches captured binaries or Ghidra."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


# One identity table for every discovered tool. A probe used to accept any
# program that exited 0 (a silent shim, an unrelated binary renamed to
# `git`, LLVM objdump mentioning "GNU", GNU readelf answering for objdump),
# so `available` attested to a name, not to the tool. Each row is the
# canonical first version line the real tool prints; identity is read from
# the first non-empty output line, except llvm-objdump, whose banner puts
# the version on a following line. The GNU rows tolerate leading U+FFFD
# replacement characters: non-UTF-8 bytes in a localized prefix decode to
# those, and that must not turn a real GNU tool into a missing one.
_VERSION_PATTERNS = {
    'python': r'Python \d+\.\d+(?:\.\d+)?(?:[a-z]+\d*)?\b',
    'git': r'git version \d+\.\d+(?:\.\d+)?\b',
    'git-lfs': r'git-lfs/\d+\.\d+\.\d+\b',
    'gpg': r'gpg \(GnuPG[^)]*\) \d+\.\d+',
    'rg': r'ripgrep \d+\.\d+\.\d+\b',
    'java': r'(?:openjdk|java) version "\d',
    # Debian/Ubuntu builds brand the banner the same way Apple/Homebrew do:
    # `Ubuntu LLVM version 18.1.3`, `Debian LLVM version 17.0.6`.
    'llvm-objdump': r'(?:Apple |Homebrew |Ubuntu |Debian )?LLVM version \d+',
}
_GNU_VERSION = r'\ufffd*\s*GNU {name}(?: \(GNU Binutils[^)]*\))? \d+\.\d+'


def _version_pattern(name):
    if name in ('objdump', 'readelf'):
        return _GNU_VERSION.format(name=name)
    if name.startswith('rust-'):
        # rustup run <version> rustc must answer as exactly that rustc.
        return r'rustc ' + re.escape(name[len('rust-'):]) + r'\b'
    return _VERSION_PATTERNS.get(name)


# A JVM launched with JAVA_TOOL_OPTIONS, _JAVA_OPTIONS or
# JDK_JAVA_OPTIONS set announces it on stderr ("Picked up
# JAVA_TOOL_OPTIONS: ...", or "NOTE: Picked up JDK_JAVA_OPTIONS:
# ..." from the launcher) before the version line, so a working
# java in such an environment (common in CI) read as unavailable
# and the announcement was reported as its version. Only those
# exact launcher lines are skipped, and only for java: the version
# must still be the first line that remains.
_JAVA_PICKED_UP = re.compile(
    r'(?:NOTE: )?Picked up (?:JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS):')


def _identity_lines(name, text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if name == 'java':
        while lines and _JAVA_PICKED_UP.match(lines[0]):
            lines.pop(0)
    return lines


def _identified(name, text):
    """True when `text` carries `name`'s canonical version identity."""
    pattern = _version_pattern(name)
    lines = _identity_lines(name, text)
    if not lines:
        return False
    if pattern is None:
        return True
    if name == 'llvm-objdump':
        return any(re.match(pattern, line) for line in lines[:4])
    return re.match(pattern, lines[0]) is not None


def _version_line(name, text):
    """The line carrying `name`'s version, for the report's version field.

    llvm-objdump's banner ("LLVM (http://llvm.org/):") precedes its
    version line, so reporting the first line attested to the banner,
    not the version -- the same offset _identified already allows for.
    Other tools spell their version on the first line; when no line
    matches the identity pattern, that first line is still reported so
    a rejected tool shows what it actually answered.
    """
    pattern = _version_pattern(name)
    lines = _identity_lines(name, text)
    if not lines:
        return ''
    if pattern is not None:
        window = lines[:4] if name == 'llvm-objdump' else lines[:1]
        for line in window:
            if re.match(pattern, line):
                return line
    return lines[0]


def _native_launcher(directory):
    """The analyzeHeadless spelling this host can actually launch.

    A Windows install tree (only analyzeHeadless.bat) discovered on POSIX,
    or the reverse, is not an available Ghidra here; rea.py's npm_shim
    selects the native shim the same way. Existence is the identity check:
    doctor never launches the launcher, so no executable-bit demand is made
    of a discovery fixture or a tarball extracted without modes.
    """
    name = 'support/analyzeHeadless.bat' if os.name == 'nt' else 'support/analyzeHeadless'
    return (directory / name).is_file()


_GHIDRA_DIR = re.compile(r'ghidra_(\d+(?:\.\d+)*)_PUBLIC')


def _ghidra_version_key(directory):
    """Order auto-discovered installs by numeric version, newest first.

    Plain name ordering is lexicographic, so ghidra_9.2.4_PUBLIC would be
    preferred over ghidra_12.1.4_PUBLIC (and 11.9 over 11.10). Only the
    canonical ghidra_<numeric version>_PUBLIC spelling is a release
    directory; digits buried in other spellings (ghidra_x99_PUBLIC,
    ghidra_1beta2_PUBLIC) do not make one, however large they look.
    """
    match = _GHIDRA_DIR.fullmatch(directory.name)
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split('.')), directory.name


def locate_ghidra():
    explicit = os.environ.get('GHIDRA_INSTALL_DIR', '').strip()
    if explicit:
        directory = Path(explicit)
        return directory if _native_launcher(directory) else None
    candidates = []
    legacy = os.environ.get('GHIDRA_HOME', '').strip()
    if legacy:
        candidates.append(Path(legacy))
    discovered = []
    for directory in (Path.home() / '.local/share/rea-tools').glob('ghidra_*_PUBLIC'):
        key = _ghidra_version_key(directory)
        if key is not None:
            discovered.append((key, directory))
    candidates.extend(directory for _key, directory in sorted(discovered, reverse=True))
    for directory in candidates:
        if _native_launcher(directory):
            return directory
    return None


def _executable_file(path):
    return path.is_file() and os.access(path, os.X_OK)


def locate_llvm():
    explicit = os.environ.get('LLVM_OBJDUMP', '').strip()
    if explicit:
        # A named file must be runnable, not merely present: returning a
        # non-executable path reports an llvm-objdump that cannot start.
        if _executable_file(Path(explicit)):
            return explicit
        return shutil.which(explicit)
    fallback_paths = [
        Path('/opt/homebrew/opt/llvm/bin/llvm-objdump'),
        Path('/usr/local/opt/llvm/bin/llvm-objdump'),
        Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'LLVM/bin/llvm-objdump.exe',
        Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / 'LLVM/bin/llvm-objdump.exe',
    ]
    return shutil.which('llvm-objdump') or next(
        (str(p) for p in fallback_paths if _executable_file(p)), None)


def probe(name, command, env=None):
    if (not isinstance(command, (list, tuple)) or not command
            or not all(isinstance(part, str) for part in command)
            or not command[0]):
        return {'name': name, 'available': False}
    try:
        p = subprocess.run(command, text=True, capture_output=True, timeout=10, encoding='utf-8', errors='replace',
                           env={**os.environ, **env} if env else None)
        text = p.stdout + p.stderr
        return {'name': name,
                'available': p.returncode == 0 and _identified(name, text),
                'version': _version_line(name, text), 'executable': command[0]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'name': name, 'available': False, 'error': str(exc)}


def probe_git_lfs():
    # A broken or impostor git-lfs shim on PATH must not mask a working
    # `git lfs`: try both spellings and keep the first that identifies.
    attempts = []
    lfs_bin = shutil.which('git-lfs')
    if lfs_bin:
        attempts.append(probe('git-lfs', [lfs_bin, 'version']))
    git_bin = shutil.which('git')
    if git_bin:
        attempts.append(probe('git-lfs', [git_bin, 'lfs', 'version']))
    for result in attempts:
        if result['available']:
            return result
    return attempts[0] if attempts else {'name': 'git-lfs', 'available': False}


def probe_gnu(name):
    # Analysis tools and tests invoke plain `objdump`/`readelf` with GNU-only
    # flags (-M intel, -wf, --debug-dump). macOS ships LLVM objdump under that name.
    result = probe(name, [shutil.which(name), '--version'])
    if result['available'] and not _identified(name, result.get('version', '')):
        result['available'] = False
    if not result['available']:
        result['hint'] = f'put GNU binutils {name} first on PATH (macOS: brew install binutils; export PATH="$(brew --prefix binutils)/bin:$PATH")'
    return result


def _properties_escape(text, index):
    """Decode one backslash escape at ``index``; return (char, consumed).

    java.util.Properties decodes ``\\uXXXX`` in keys and values alike, so
    ``application.versio\\u006e`` is the ``application.version`` key and
    ``12\\u002e1`` is the version ``12.1``. A malformed unicode escape
    (fewer than four hex digits) must not crash the preflight: it falls
    back to the escaped character itself, like any other escape.
    """
    escaped = text[index + 1]
    if escaped == 'u':
        digits = text[index + 2:index + 6]
        if len(digits) == 4 and all(c in '0123456789abcdefABCDEF'
                                    for c in digits):
            return chr(int(digits, 16)), 6
    return {'t': '\t', 'n': '\n', 'r': '\r', 'f': '\f'}.get(
        escaped, escaped), 2


def _properties_unescape(text):
    """Decode properties escapes in a value the same way as in a key."""
    out, index = [], 0
    while index < len(text):
        if text[index] == '\\' and index + 1 < len(text):
            decoded, consumed = _properties_escape(text, index)
            out.append(decoded)
            index += consumed
        else:
            out.append(text[index])
            index += 1
    return ''.join(out)


def _ghidra_version(ghidra):
    """Read application.version the way a Java properties file spells it.

    Optional whitespace and either separator, a BOM, non-UTF-8 bytes and a
    repeated key (last one wins, as in java.util.Properties) must not crash
    the preflight or report a stale/empty version. The separator may also
    be bare whitespace (``application.version 12.1``), the key may escape
    its dot (``application\\.version``), a ``\\uXXXX`` escape may spell
    any key or value character, and a trailing backslash joins
    the next line onto the value; those spellings reported no version, or
    a truncated one ending in the continuation backslash. The value itself
    stays opaque: doctor reports what the installation claims, it does not
    second-guess the spelling.
    """
    properties = ghidra / 'Ghidra/application.properties'
    if not properties.is_file():
        return None
    try:
        text = properties.read_text(encoding='utf-8-sig', errors='replace')
    except OSError:
        return None
    # Logical lines first: an odd run of trailing backslashes continues
    # the line, and the continuation's leading whitespace is not value.
    logical, pending = [], None
    for line in text.splitlines():
        if pending is not None:
            line = pending + line.lstrip(' \t\f')
            pending = None
        stripped = line.lstrip(' \t\f')
        if stripped[:1] not in ('#', '!'):
            trailing = len(line) - len(line.rstrip('\\'))
            if trailing % 2:
                pending = line[:-1]
                continue
        logical.append(line)
    if pending is not None:
        logical.append(pending)
    version = None
    for line in logical:
        line = line.lstrip(' \t\f')
        if not line or line[0] in '#!':
            continue
        key, index = [], 0
        while index < len(line):
            char = line[index]
            if char == '\\' and index + 1 < len(line):
                decoded, consumed = _properties_escape(line, index)
                key.append(decoded)
                index += consumed
            elif char in ' \t\f=:':
                break
            else:
                key.append(char)
                index += 1
        if ''.join(key) != 'application.version':
            continue
        rest = line[index:].lstrip(' \t\f')
        if rest[:1] in ('=', ':'):
            rest = rest[1:].lstrip(' \t\f')
        version = _properties_unescape(rest.strip()) or None
    return version

def report():
    required = [probe('python', [sys.executable, '--version'])]
    for name, args in [('git', ['--version']), ('gpg', ['--version']), ('rg', ['--version'])]:
        required.append(probe(name, [shutil.which(name), *args]))
    required.append(probe_git_lfs())
    required.extend(probe_gnu(name) for name in ['objdump', 'readelf'])
    optional = [probe('llvm-objdump', [locate_llvm(), '--version']), probe('java', [shutil.which('java'), '-version'])]
    rustup = shutil.which('rustup')
    for version in ['1.94.1', '1.95.0']:
        # This preflight is read-only, but `rustup run <version> ...`
        # auto-installs a missing toolchain by default
        # (RUSTUP_AUTO_INSTALL defaults to 1): `make doctor` on a host
        # without the pinned toolchain would download and write it into
        # ~/.rustup -- and the 10s probe timeout would kill that install
        # partway. Report a missing toolchain as unavailable instead;
        # installing it stays setup.sh's explicit job.
        optional.append(probe('rust-' + version,
                              [rustup, 'run', version, 'rustc', '--version'],
                              env={'RUSTUP_AUTO_INSTALL': '0'}))
    ghidra = locate_ghidra()
    return {'analysis_ready': all(t['available'] for t in required) and sys.version_info >= (3, 10),
            'exact_rebuild_ready': False,
            'missing_rebuild_evidence': ['Recovered Cargo manifests and dependency locks', 'Target Linux build flags and exact LLVM/fork provenance', 'Accepted reconstructed implementation and comparison harness'],
            'required_tools': required, 'optional_tools': optional,
            'ghidra': {'available': ghidra is not None, 'home': str(ghidra) if ghidra else None,
                       'version': _ghidra_version(ghidra) if ghidra else None, 'started': False},
            'captured_binaries_executed': False}


if __name__ == '__main__':
    data = report()
    print(json.dumps(data, indent=2))
    raise SystemExit(0 if data['analysis_ready'] else 1)
