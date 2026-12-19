"""Check that hl-node ships a notice for each Rust standard library dependency at the
version node #115 links (#3929, delivery area 5). Static only; run from the repository root.

    python3 research/work-items/RE-002-i3929-std-notice-versions/verify.py [--crate addr2line-0.25.1.crate]
"""
import hashlib
import html
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOCK = HERE / 'library-1.95.0.Cargo.lock'
LOCK_SHA = '24ee3436f747470180e01a14bb9dea54eba96be15f65ab0407922a7132de84b4'
RUSTC_COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
SCRIPT = ROOT / 'src/hl-node/collect-notices.sh'
NOTICES = ROOT / 'src/hl-node/notices'
LINKED = ROOT / 'research/work-items/RE-002-i3929-native-source-licenses/linked-std-packages.txt'
ADDR2LINE_CRATE = '1b5d307320b3181d6d7954e663bd7c774a838b8220fe0593c86d9fb09f498b4b'
LICENCES = {
    'LICENSE-APACHE': 'a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2',
    'LICENSE-MIT': 'e99d88d232bf57d70f0fb87f6b496d44b6653f99f8a63d250a54c61ea4bcde40',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def lock_versions(text):
    out = {}
    for p in tomllib.loads(text)['package']:
        if 'source' in p:
            out.setdefault(p['name'], []).append((p['version'], p.get('checksum')))
    return out


def binary_deps(data):
    """Third-party crate directories named in the binary's /rust/deps/ source paths."""
    return {m.group(1).decode(): m.group(2).decode()
            for m in re.finditer(rb'/rust/deps/([a-z0-9_-]+?)-(\d+\.\d+\.\d+)/', data)}


def script_packages(text):
    """name -> version for every standard library package the collector names."""
    found = {}
    for m in re.finditer(r'for package in ([^;]+);', text):
        for item in m.group(1).split():
            name, version = item.rsplit('-', 1)
            found[name] = version
    for m in re.finditer(r'src/hl-node/notices/([a-z0-9_-]+?)-(\d+\.\d+\.\d+)', text):
        found[m.group(1)] = m.group(2)
    return found


def check(data, lock_text, script_text, notices_dir):
    errors = []
    lock = lock_versions(lock_text)
    deps = binary_deps(data)
    if f'/rustc/{RUSTC_COMMIT}/library/'.encode() not in data:
        errors.append('binary does not name rustc commit ' + RUSTC_COMMIT)
    for name, version in sorted(deps.items()):
        if [v for v, _ in lock.get(name, [])] != [version]:
            errors.append(f'binary names {name}-{version}, lock has {lock.get(name)}')
    linked = LINKED.read_text().split()
    named = script_packages(script_text)
    copyright_library = {'cfg-if', 'gimli', 'hashbrown', 'libc', 'rustc-demangle'}
    for name in linked:
        versions = [v for v, _ in lock.get(name, [])]
        if len(versions) != 1:
            errors.append(f'{name}: lock versions {versions}')
            continue
        if name in copyright_library:
            continue
        if named.get(name) != versions[0]:
            errors.append(f'collector names {name}-{named.get(name)}, lock selects {versions[0]}')
    if set(named) - set(linked):
        errors.append(f'collector names unlinked packages {sorted(set(named) - set(linked))}')
    if lock.get('addr2line') != [('0.25.1', ADDR2LINE_CRATE)]:
        errors.append(f'addr2line lock entry {lock.get("addr2line")}')
    for name, digest in LICENCES.items():
        path = notices_dir / 'addr2line-0.25.1' / name
        if not path.is_file() or sha(path.read_bytes()) != digest:
            errors.append(f'{path} differs from the addr2line 0.25.1 crate')
    return errors, deps, named


def toolchain(report):
    """Observations on the installed Rust 1.95.0 notice files, if that toolchain is present."""
    try:
        if not subprocess.check_output(['rustc', '--version'], text=True).startswith('rustc 1.95.0 '):
            return
        doc = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()) / 'share/doc/rust'
    except (OSError, subprocess.CalledProcessError):
        return
    full = (doc / 'COPYRIGHT.html').read_text(encoding='utf-8')
    library = (doc / 'COPYRIGHT-library.html').read_text(encoding='utf-8')
    heads = set(re.findall(r'<h3>📦 ([^<]+)</h3>', full))
    lib_heads = set(re.findall(r'<h3>📦 ([^<]+)</h3>', library))
    report.append('toolchain COPYRIGHT.html sha256 ' + sha(full.encode()))
    report.append('toolchain COPYRIGHT-library.html sha256 ' + sha(library.encode()))
    report.append('COPYRIGHT.html addr2line sections ' + ' '.join(sorted(h for h in heads if h.startswith('addr2line-'))))
    assert 'addr2line-0.25.1' not in heads and 'addr2line-0.25.1' not in lib_heads
    for item in ('adler2-2.0.1', 'memchr-2.7.6', 'miniz_oxide-0.8.9', 'object-0.37.3'):
        assert item in heads and item not in lib_heads, item
    for item in ('cfg-if-1.0.4', 'gimli-0.32.3', 'hashbrown-0.16.1', 'libc-0.2.178', 'rustc-demangle-0.1.27'):
        assert item in lib_heads, item
    section = full.split('<h3>📦 addr2line-0.24.2</h3>', 1)[1].split('<h3>', 1)[0]
    for name in LICENCES:
        body = re.search(rf'<code>{name}</code></summary>\s*<pre>(.*?)</pre>', section, re.S).group(1)
        own = (NOTICES / 'addr2line-0.25.1' / name).read_text(encoding='utf-8')
        report.append(f'0.24.2 section {name} equals 0.25.1 file after strip: {html.unescape(body).strip() == own.strip()}')


def main():
    data = BINARY.read_bytes()
    assert sha(data) == SHA, 'target digest'
    lock_text = LOCK.read_text()
    assert sha(LOCK.read_bytes()) == LOCK_SHA, 'lock digest'
    script_text = SCRIPT.read_text()
    errors, deps, named = check(data, lock_text, script_text, NOTICES)
    report = ['binary /rust/deps: ' + ' '.join(f'{k}-{v}' for k, v in sorted(deps.items())),
              f'binary /rustc/{RUSTC_COMMIT}/library/ paths: {data.count(f"/rustc/{RUSTC_COMMIT}/library/".encode())}',
              'collector std packages: ' + ' '.join(f'{k}-{v}' for k, v in sorted(named.items()))]
    if '--crate' in sys.argv:
        crate = Path(sys.argv[sys.argv.index('--crate') + 1]).read_bytes()
        assert sha(crate) == ADDR2LINE_CRATE, 'crate digest'
        with tarfile.open(fileobj=__import__('io').BytesIO(crate)) as tar:
            for name in LICENCES:
                member = tar.extractfile(f'addr2line-0.25.1/{name}').read()
                assert member == (NOTICES / 'addr2line-0.25.1' / name).read_bytes(), name
        report.append('crate addr2line-0.25.1 licence files byte-equal: OK')
    toolchain(report)

    # Controls: each must be rejected.
    controls = {
        'lock selects addr2line 0.24.2': (data, lock_text.replace('version = "0.25.1"', 'version = "0.24.2"'), script_text, NOTICES),
        'collector names addr2line 0.24.2': (data, lock_text, script_text.replace('notices/addr2line-0.25.1', 'notices/addr2line-0.24.2'), NOTICES),
        'collector names memchr 2.7.5': (data, lock_text, script_text.replace('memchr-2.7.6', 'memchr-2.7.5'), NOTICES),
        'binary names gimli 0.31.1': (data.replace(b'/rust/deps/gimli-0.32.3/', b'/rust/deps/gimli-0.31.1/'), lock_text, script_text, NOTICES),
        'binary rustc commit changed': (data.replace(RUSTC_COMMIT.encode(), b'0' * 40), lock_text, script_text, NOTICES),
        'notices directory missing': (data, lock_text, script_text, HERE / 'absent'),
    }
    for label, args in controls.items():
        rejected = bool(check(*args)[0])
        report.append(f'control {label}: {"rejected" if rejected else "ACCEPTED"}')
        assert rejected, label
    print('\n'.join(report))
    if errors:
        print('\n'.join('FAIL ' + e for e in errors))
        sys.exit(1)
    print('OK: every linked standard library dependency has a notice at the version #115 links')


if __name__ == '__main__':
    main()
