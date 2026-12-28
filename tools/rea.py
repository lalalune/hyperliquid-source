#!/usr/bin/env python3
"""Launch the pinned REA package with a supported Node and native analysis tools."""
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from doctor import locate_ghidra
from artifacts import check, load_manifest, manifest_path_key
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



ROOT = Path(__file__).resolve().parents[1]


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'Duplicate key in REA config input: {key}')
        out[key] = value
    return out


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f'non-finite JSON number {text!r}')
    return value


def _reject_constant(text):
    raise ValueError(f'non-JSON number {text!r}')


# One canonical version spelling: decimal components without leading
# zeros, bounded so a hostile digit run cannot crash int() conversion.
_VERSION = re.compile(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})')


def _canonical_version(value):
    """(major, minor, patch) for a canonical ``x.y.z`` string, else None."""
    if type(value) is not str:
        return None
    match = _VERSION.fullmatch(value)
    return tuple(map(int, match.groups())) if match else None


def _is_identity(value):
    """A config name/value matched exactly downstream: no padding/control."""
    return (type(value) is str and bool(value) and value == value.strip()
            and all(ord(ch) >= 0x20 and ord(ch) != 0x7f for ch in value))


def validate_config(config):
    """Return ``config`` unchanged, or raise ValueError naming the defect.

    The launcher is the reader that actually selects the binary and the
    runtime, yet it used to accept any JSON shape: a list top level, an
    int ``preferred_node`` (``'v' + 24`` TypeError in find_node), a list
    ``default_target`` (unhashable in main), a list ``profiles``, an
    escaping or alias-spelled target path (never matching the manifest
    entry it must equal), two targets naming one file under case-folded
    spellings, or a ``default_target`` naming no target at all -- each
    surfacing later as a raw traceback or a misleading lookup failure.
    This applies the contract tools/rea_smoke.py validate_config already
    enforces on the same file, plus the launcher's own identities.
    Fields stay optional here; consumers keep their missing-field errors.
    Unknown fields stay tolerated for forward compatibility.
    """
    label = 'config/rea.json'
    if not isinstance(config, dict):
        raise ValueError(f'Invalid {label}: expected an object')
    for field in ('package', 'version', 'provider', 'default_target'):
        if field in config and not _is_identity(config[field]):
            raise ValueError(f'Invalid {label}: {field} must be a non-empty string')
    if 'policy' in config and type(config['policy']) is not str:
        raise ValueError(f'Invalid {label}: policy must be a string')
    if 'preferred_node' in config and _canonical_version(config['preferred_node']) is None:
        raise ValueError(f'Invalid {label}: preferred_node must be a canonical x.y.z version')
    targets = config.get('targets')
    if targets is not None:
        if not isinstance(targets, dict) or not targets:
            raise ValueError(f'Invalid {label}: targets must be a non-empty object')
        seen = {}
        for name, relative in targets.items():
            if not _is_identity(name):
                raise ValueError(f'Invalid {label}: target name {name!r} is not an identity')
            try:
                key = manifest_path_key(relative)
            except ValueError:
                raise ValueError(
                    f'Invalid {label}: target {name!r} must name a canonical '
                    'repository-relative artifact path') from None
            if key in seen:
                raise ValueError(
                    f'Invalid {label}: targets {seen[key]!r} and {name!r} name one file')
            seen[key] = name
        if 'default_target' in config and config['default_target'] not in targets:
            raise ValueError(f'Invalid {label}: default_target names no target')
    profiles = config.get('profiles')
    if profiles is not None:
        if not isinstance(profiles, dict):
            raise ValueError(f'Invalid {label}: profiles must be an object')
        for name, profile in profiles.items():
            if not _is_identity(name) or not isinstance(profile, dict):
                raise ValueError(f'Invalid {label}: profile {name!r} must be an object')
            analyzers = profile.get('disabled_analyzers')
            if analyzers is not None and (
                    not isinstance(analyzers, list)
                    or any(not _is_identity(item) or ',' in item for item in analyzers)
                    or len(set(analyzers)) != len(analyzers)):
                raise ValueError(
                    f'Invalid {label}: profile {name!r} disabled_analyzers '
                    'must be a list of distinct analyzer names')
            if 'coverage' in profile and type(profile['coverage']) is not str:
                raise ValueError(
                    f'Invalid {label}: profile {name!r} coverage must be a string')
    return config


def load_config(path):
    try:
        text = Path(path).read_bytes().decode('utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f'Invalid config/rea.json: {error}') from error
    try:
        config = json.loads(text, object_pairs_hook=_unique_object,
                            parse_float=_finite_float,
                            parse_constant=_reject_constant)
    except ValueError as error:
        raise ValueError(f'Invalid config/rea.json: {error}') from error
    return validate_config(config)


CONFIG = load_config(ROOT / 'config/rea.json')


def supported_node(version):
    # ``node --version`` prints one canonical line; padding, leading
    # zeros or an unbounded digit run are not that identity (the last
    # used to crash int() instead of reading as unsupported).
    if type(version) is str and version.endswith('\n'):
        version = version[:-2] if version.endswith('\r\n') else version[:-1]
    parsed = _canonical_version(version[1:] if type(version) is str
                                and version.startswith('v') else version)
    if parsed is None:
        return False
    major, minor, patch = parsed
    return ((major == 22 and (minor, patch) >= (23, 4)) or
            (major == 24 and (minor, patch) >= (22, 1)) or
            (major, minor, patch) >= (26, 12, 1))


def _nvm_node_candidates(home=None):
    """nvm-installed Node executables, newest version first.

    Directory names sort lexicographically, so v24.22.9 would be
    preferred over v24.22.10 -- the same trap doctor's Ghidra
    discovery orders numerically. Order by the parsed canonical
    version instead; non-canonical directory names go last.
    """
    base = (Path.home() if home is None else Path(home)) / '.nvm/versions/node'
    def key(path):
        name = path.parent.parent.name
        parsed = _canonical_version(name[1:]) if name.startswith('v') else None
        return (parsed is not None, parsed or (0, 0, 0), name)
    return [str(path) for path in sorted(base.glob('*/bin/node'), key=key, reverse=True)]


def find_node():
    explicit = os.environ.get('REA_NODE')
    if explicit:
        # A bare executable name is probed through PATH by subprocess, so
        # resolve it through PATH too: Path('node').resolve() would name
        # a nonexistent file in the current directory instead, and the
        # launcher/npm shim would then look beside that wrong path.
        if os.sep not in explicit and (os.altsep is None or os.altsep not in explicit):
            explicit = shutil.which(explicit) or explicit
        candidates = [explicit]
    else:
        if 'preferred_node' not in CONFIG:
            raise ValueError('config/rea.json missing preferred_node')
        candidates = [str(Path.home() / '.nvm/versions/node' / ('v' + CONFIG['preferred_node']) / 'bin/node'),
                      shutil.which('node')]
        # The shell's first Node can be incompatible while a later PATH
        # entry already contains a supported runtime. Keep PATH order.
        candidates += [shutil.which('node', path=directory) for directory in os.get_exec_path()]
        candidates += ['/opt/homebrew/bin/node', '/usr/local/bin/node']
        candidates += _nvm_node_candidates()
    for item in dict.fromkeys(c for c in candidates if c):
        try:
            result = subprocess.run([item, '--version'], capture_output=True, text=True, timeout=5, encoding='utf-8')
            if result.returncode == 0 and supported_node(result.stdout):
                return Path(item).resolve()
        except (OSError, subprocess.TimeoutExpired):
            continue
    raise ValueError('REA 7.2.0 needs Node ^22.23.4, ^24.22.1 or >=26.12.1. Install the .nvmrc version or set REA_NODE to a supported executable.')


def find_java_home(java):
    """Resolve a full JDK, including macOS's system launcher and Java 8 JREs."""
    executable = Path(java).resolve()
    if sys.platform == 'darwin' and executable == Path('/usr/bin/java').resolve():
        # This is an OS launcher, not a JDK at /usr. Use the platform JDK
        # resolver without dumping potentially private JVM properties.
        try:
            result = subprocess.run(['/usr/libexec/java_home'], capture_output=True,
                                    text=True, timeout=5, encoding='utf-8')
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode or not _strip_strict(result.stdout):
            return None
        home = Path(_strip_strict(result.stdout))
        if not home.is_absolute():
            return None
    else:
        home = executable.parent.parent
    # A Windows JDK spells its launchers java.exe/javac.exe, and
    # shutil.which('java') finds java.exe through PATHEXT there, so the
    # full-JDK check must look for the spelling the selected executable
    # itself carries or a JDK on PATH is never recognised as JAVA_HOME.
    suffix = '.exe' if executable.name.lower().endswith('.exe') else ''
    # Java 8 can expose the nested JRE executable even when a full JDK exists.
    if home.name == 'jre' and (home.parent / 'bin' / ('javac' + suffix)).is_file():
        home = home.parent
    if (home / 'bin' / ('java' + suffix)).is_file() and (home / 'bin' / ('javac' + suffix)).is_file():
        return home
    return None


def environment(node):
    env = os.environ.copy()
    env['PATH'] = str(node.parent) + os.pathsep + env.get('PATH', '')
    # Explicit user configuration wins over automatic workstation discovery.
    if not env.get('GHIDRA_INSTALL_DIR'):
        ghidra = locate_ghidra()
        if ghidra:
            env['GHIDRA_INSTALL_DIR'] = str(ghidra)
    if not env.get('JAVA_HOME'):
        java = shutil.which('java', path=env['PATH'])
        if java:
            home = find_java_home(java)
            if home is not None:
                env['JAVA_HOME'] = str(home)
    return env


def target(name):
    if 'provider' not in CONFIG:
        raise ValueError('config/rea.json missing provider')
    if 'targets' not in CONFIG:
        raise ValueError('config/rea.json missing targets')
    relative = CONFIG['targets'][name]
    item = next((i for i in load_manifest(ROOT)['files'] if i['path'] == relative), None)
    if item is None:
        raise ValueError(f'config/rea.json target {name!r} has no provenance/artifacts.json entry')
    missing = [field for field in ('size', 'sha256') if field not in item]
    if missing:
        raise ValueError(f'config/rea.json target {name!r} manifest entry for {relative!r} is missing {", ".join(missing)}')
    check(ROOT / relative, item)
    return {'path': str(ROOT / relative), 'sha256': item['sha256'], 'provider_id': CONFIG['provider']}


def npm_shim(node, platform=None):
    """Return the npm entry point beside `node` for this platform.

    Node ships an extensionless POSIX `npm` script and an `npm.cmd` batch shim
    side by side on Windows. Picking `npm` there hands a shell script to
    CreateProcess, so `make rea-install` fails before npm sees an argument.
    """
    platform = os.name if platform is None else platform
    names = ('npm.cmd', 'npm.bat') if platform == 'nt' else ('npm',)
    for name in names:
        candidate = node.parent / name
        if candidate.is_file():
            return candidate
    raise ValueError(f'npm missing beside {node}; install npm for this runtime')


def run_install(node, env, windows=None):
    """Run `npm ci` for the pinned REA package.

    POSIX replaces the launcher process as before. Windows cannot exec a batch
    shim, so it runs it and returns the status for the caller to propagate.
    """
    windows = os.name == 'nt' if windows is None else windows
    npm = npm_shim(node, 'nt' if windows else 'posix')
    command = [str(npm), 'ci', '--ignore-scripts', '--no-audit', '--no-fund']
    if windows:
        return subprocess.run(command, env=env).returncode
    os.execvpe(command[0], command, env)
    return None


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == 'target':
        if len(args) > 2:
            raise ValueError('Usage: rea.py target [115|visor]; unexpected extra arguments')
        if 'targets' not in CONFIG:
            raise ValueError('config/rea.json missing targets')
        if len(args) == 2:
            name = args[1]
        elif 'default_target' not in CONFIG:
            raise ValueError('config/rea.json missing default_target')
        else:
            name = CONFIG['default_target']
        if name not in CONFIG['targets']:
            raise ValueError('Unknown target; use 115 or visor')
        print(json.dumps(target(name), indent=2))
        return
    profile = None
    if args[:1] == ['--profile']:
        if len(args) < 3 or args[1] not in CONFIG.get('profiles', {}):
            raise ValueError('Unknown REA profile')
        profile = CONFIG['profiles'][args[1]]
        args = args[2:]
    node = find_node()
    env = environment(node)
    if profile is not None:
        if not isinstance(profile, dict) or 'disabled_analyzers' not in profile:
            raise ValueError('config/rea.json profile missing disabled_analyzers')
        disabled = profile['disabled_analyzers']
        if not isinstance(disabled, list) or any(
                not isinstance(name, str) or not name or ',' in name for name in disabled):
            raise ValueError('config/rea.json profile disabled_analyzers must be a list of analyzer names')
        env['REA_GHIDRA_DISABLED_ANALYZERS'] = ','.join(disabled)
    if args and args[0] == 'install':
        os.chdir(ROOT)
        status = run_install(node, env)
        if status is not None:
            raise SystemExit(status)
        return
    package = ROOT / 'node_modules/rea-agents'
    if not (package / 'package.json').is_file():
        raise ValueError('Pinned REA package is absent. Run make rea-install.')
    metadata = json.loads((package / 'package.json').read_text(encoding='utf-8'))
    if 'version' not in CONFIG:
        raise ValueError('config/rea.json missing version')
    if metadata.get('version') != CONFIG['version']:
        raise ValueError('REA package version differs from config/rea.json; run make rea-install')
    command = [str(node), str(package / 'scripts/rea.mjs'), *(args or ['--help'])]
    os.chdir(ROOT)
    if sys.platform == 'win32':
        # Windows exec overlays do not return the child's failure status.
        raise SystemExit(os.spawnve(os.P_WAIT, command[0], command, env))
    os.execvpe(command[0], command, env)


if __name__ == '__main__':
    try:
        main()
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
