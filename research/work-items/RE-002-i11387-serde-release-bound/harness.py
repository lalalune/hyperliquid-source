#!/usr/bin/env python3
"""Build probe.rs against the in-tree serde 1.0.228 and 1.0.229 source sets.

MIT. Offline only: every dependency is a vendored path in this repository.
For each release this writes, under work/i11387-serde-probe/<release>/:
  expanded.rs  rustc -Zunpretty=expanded output (RUSTC_BOOTSTRAP=1 on stable)
  probe.s      --emit=asm, opt-level 3, codegen-units 1
Prints a JSON summary that verify.py compares with records.json.
"""
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work' / 'i11387-serde-probe'

COMMON = {
    'proc-macro2': 'src/node-runtime/vendor/proc-macro2-1.0.107',
    'quote': 'src/node-runtime/vendor/quote-1.0.47',
    'unicode-ident': 'src/node-runtime/vendor/unicode-ident-1.0.27',
}
SETS = {
    '1.0.228': {
        'serde': 'src/node115-db/vendor/serde-1.0.228',
        'serde_core': 'src/node115-db/vendor/serde_core-1.0.228',
        'serde_derive': 'src/node115-db/vendor/serde_derive-1.0.228',
        'syn': 'src/node115-l1-block-number-precompile/vendor/syn-2.0.119',
    },
    '1.0.229': {
        'serde': 'src/node-runtime/vendor/serde-1.0.229',
        'serde_core': 'src/node-runtime/vendor/serde_core-1.0.229',
        'serde_derive': 'src/node-runtime/vendor/serde_derive-1.0.229',
        'syn': 'src/node-runtime/vendor/syn-3.0.10',
    },
}
# Normalisation masks, all identity-only: v0 crate disambiguators, legacy
# symbol hashes, anonymous-constant label hashes, the CGU file label, the
# versioned private module name (`__private228`/`__private229`) and vendored
# source directory names in panic paths.
MASKS = (
    (re.compile(rb'Cs[0-9A-Za-z]+_'), b'CsX_'),
    (re.compile(rb'17h[0-9a-f]{16}E'), b'17hHASHE'),
    (re.compile(rb'\.Lanon\.[0-9a-f]+\.'), b'.Lanon.H.'),
    (re.compile(rb'serde_probe\.[0-9a-f]+-cgu'), b'serde_probe.H-cgu'),
    (re.compile(rb'__private22[89]'), b'__privateNNN'),
    (re.compile(rb'(serde(?:_core|_derive)?)-1\.0\.22[89]'), rb'\1-1.0.X'),
)


def normalise(data):
    counts = []
    for pattern, replacement in MASKS:
        data, n = pattern.subn(replacement, data)
        counts.append(n)
    return data, counts


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(release, sources):
    paths = {**COMMON, **sources}
    lines = ['[package]', 'name = "serde-probe"', 'version = "0.0.0"', 'edition = "2021"', 'publish = false', '',
             '[lib]', 'path = "src/lib.rs"', '',
             '[dependencies]', f'serde = {{ version = "={release}", features = ["derive"] }}', '',
             '[workspace]', '', '[patch.crates-io]']
    lines += [f'{name} = {{ path = "{ROOT / path}" }}' for name, path in sorted(paths.items())]
    return '\n'.join(lines) + '\n'


def run(cmd, cwd, env=None):
    done = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True)
    if done.returncode:
        sys.stderr.write(done.stderr.decode(errors='replace'))
        raise SystemExit(f'failed: {" ".join(cmd)}')
    return done


ANON_DEF = re.compile(rb'^(\.Lanon\.H\.\d+):\n((?:\t[^\n]*\n)*)', re.M)
ANON_REF = re.compile(rb'\.Lanon\.H\.\d+')
LOCAL = (
    (re.compile(rb'\.Lfunc_end\d+'), b'.Lfunc_endN'),
    (re.compile(rb'\.L(BB|JTI)\d+_'), rb'.L\1N_'),
    (re.compile(rb'\.Ltmp\d+'), b'.LtmpN'),
)


def by_content(asm):
    """Name each anonymous constant by its data, so emission order cannot matter.

    The CGU orders items by symbol hash, which differs between the two builds;
    `.Lanon.<hash>.<index>` and function-local label numbers follow that order.
    """
    data = {m.group(1): m.group(2) for m in ANON_DEF.finditer(asm)}
    names = {}
    for _ in range(3):  # constants may reference other constants
        names = {label: b'.Lanon.' + hashlib.sha256(ANON_REF.sub(lambda r: names.get(r.group(0), b'?'), body))
                 .hexdigest()[:16].encode() for label, body in data.items()}
    asm = ANON_REF.sub(lambda r: names.get(r.group(0), r.group(0)), asm)
    for pattern, replacement in LOCAL:
        asm = pattern.sub(replacement, asm)
    return asm


def functions(asm):
    """Split normalised assembly into {symbol: body} at .type @function markers."""
    out, name, body = {}, None, []
    for line in by_content(asm).split(b'\n'):
        m = re.match(rb'\t\.type\t(\S+),@function', line)
        if m:
            name, body = m.group(1), []
        elif name:
            body.append(line)
            if line == b'\t.cfi_endproc':
                out[name] = b'\n'.join(body)
                name = None
    return out


def constants(asm):
    """Sorted content digests of the anonymous constants (rodata) in the unit."""
    named = by_content(asm)
    return sorted(m.group(1).decode() for m in re.finditer(rb'^\.Lanon\.([0-9a-f]{16}):', named, re.M))


def build(release, sources=None):
    sources = sources or SETS[release]
    crate = WORK / release
    shutil.rmtree(crate, ignore_errors=True)
    (crate / 'src').mkdir(parents=True)
    (crate / 'Cargo.toml').write_text(manifest(release.split('-')[0], sources))
    shutil.copyfile(HERE / 'probe.rs', crate / 'src' / 'lib.rs')
    # Remap each vendored source root to one release-free prefix, as #115's
    # panic paths do (`.../z_vendor/<crate>/src/...`), so Location constants
    # compare by (file, line, column) and not by checkout directory.
    remap = ' '.join(f'--remap-path-prefix={ROOT / path}=/z_vendor/{name}'
                     for name, path in sorted({**COMMON, **sources}.items()))
    env = dict(os.environ, CARGO_TARGET_DIR=str(crate / 'target'), RUSTC_BOOTSTRAP='1',
               CARGO_HOME=str(WORK / 'cargo-home'), RUSTFLAGS=remap)
    run(['cargo', 'generate-lockfile', '--offline'], crate, env)
    lock = (crate / 'Cargo.lock').read_text()
    expanded = run(['cargo', 'rustc', '--offline', '--locked', '--release', '--lib', '-q', '--',
                    '-Zunpretty=expanded'], crate, env).stdout
    run(['cargo', 'rustc', '--offline', '--locked', '--release', '--lib', '-q', '--',
         '--emit=asm', '-Ccodegen-units=1'], crate, env)
    asm = next(sorted((crate / 'target' / 'release' / 'deps').glob('serde_probe-*.s'))).read_bytes()
    (crate / 'expanded.rs').write_bytes(expanded)
    (crate / 'probe.s').write_bytes(asm)
    norm, asm_masks = normalise(asm)
    expanded_norm, expanded_masks = normalise(expanded)
    funcs = functions(norm)
    resolved = sorted(re.findall(r'name = "(serde(?:_core|_derive)?|syn)"\nversion = "([^"]+)"', lock))
    return {
        'lock_packages': resolved,
        'expanded_sha256': sha(expanded),
        'expanded_bytes': len(expanded),
        'expanded_normalised_sha256': sha(expanded_norm),
        'expanded_mask_counts': expanded_masks,
        'asm_raw_sha256': sha(asm),
        'asm_bytes': len(asm),
        'asm_normalised_sha256': sha(norm),
        'asm_mask_counts': asm_masks,
        'functions': len(funcs),
        'typed_functions': len(re.findall(rb'^\t\.type\t\S+,@function$', norm, re.M)),
        'in_place_functions': sorted(k.decode() for k in funcs if b'in_place_' in k and b'serde_probe' in k),
        'function_digests': {k.decode(): sha(v) for k, v in sorted(funcs.items())},
        'constant_digests': constants(norm),
        # identical-code-folding aliases (`alias = target`), compared as a map
        'aliases': dict(sorted((k.decode(), v.decode()) for k, v in
                               re.findall(rb'^(\S+) = (\S+)$', by_content(norm), re.M))),
    }


# Mutation control: the 1.0.228 set with one semantic edit in the exact
# seq_impl! in-place visitor that changed between 1.0.228 and 1.0.229 (the
# collection is no longer cleared). The comparison must report the in-place
# functions as different, showing it can see a change in that code.
CONTROL_OLD = '$clear(&mut self.0);'
CONTROL_NEW = '/* control: no clear */'


def control_sources():
    original = ROOT / SETS['1.0.228']['serde_core']
    copy = WORK / 'control-src' / 'serde_core-1.0.228'
    shutil.rmtree(copy.parent, ignore_errors=True)
    shutil.copytree(original, copy)
    impls = copy / 'src' / 'de' / 'impls.rs'
    text = impls.read_text()
    if text.count(CONTROL_OLD) != 1:
        raise SystemExit('control edit site not unique')
    impls.write_text(text.replace(CONTROL_OLD, CONTROL_NEW))
    return {**SETS['1.0.228'], 'serde_core': str(copy)}


def compare(a, b):
    return {
        'expanded_equal': a['expanded_sha256'] == b['expanded_sha256'],
        'expanded_normalised_equal': a['expanded_normalised_sha256'] == b['expanded_normalised_sha256'],
        'asm_raw_equal': a['asm_raw_sha256'] == b['asm_raw_sha256'],
        'asm_normalised_equal': a['asm_normalised_sha256'] == b['asm_normalised_sha256'],
        'function_sets_equal': a['function_digests'] == b['function_digests'],
        'constant_sets_equal': a['constant_digests'] == b['constant_digests'],
        'alias_maps_equal': a['aliases'] == b['aliases'],
        'differing_functions': sorted(k for k in set(a['function_digests']) | set(b['function_digests'])
                                      if a['function_digests'].get(k) != b['function_digests'].get(k)),
    }


def main():
    rustc = run(['rustc', '--version'], ROOT).stdout.decode().strip()
    builds = {release: build(release) for release in SETS}
    builds['1.0.228-control'] = build('1.0.228-control', control_sources())
    result = {'rustc': rustc, 'builds': builds,
              'release_pair': compare(builds['1.0.228'], builds['1.0.229']),
              'mutation_control': compare(builds['1.0.228'], builds['1.0.228-control'])}
    norm_a = normalise((WORK / '1.0.228' / 'expanded.rs').read_bytes())[0].decode().split('\n')
    norm_b = normalise((WORK / '1.0.229' / 'expanded.rs').read_bytes())[0].decode().split('\n')
    delta = '\n'.join(difflib.unified_diff(norm_a, norm_b, '1.0.228', '1.0.229', n=0, lineterm='')) + '\n'
    (WORK / 'expanded-normalised.diff').write_text(delta)
    result['release_pair']['expanded_normalised_diff_lines'] = sum(
        1 for line in delta.split('\n') if line[:1] in '+-' and line[:3] not in ('+++', '---'))
    result['release_pair']['expanded_normalised_diff_sha256'] = sha(delta.encode())
    print(json.dumps(result, indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
