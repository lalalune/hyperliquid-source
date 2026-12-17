"""Rebuild source variants of the reader in a scratch copy and report size and listing differences.

Usage: python3 -B variants.py WORKDIR [NAME ...]. Each variant applies text
substitutions to a copy of this workspace, builds it with the committed lock
and reports the extent of read_from_file::<AlertConfig> and the number of
differing lines between objdump listings of it and node 0x47735e0..0x477390a
(rip displacements and branch targets masked), plus the fewest differing lines
of any rebuilt reader closure for each first-instance closure. The committed
source is 'final'.
"""
import difflib, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
LIB = 'model/src/lib.rs'
RMP_OK = '''        let value = rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))?;
        Ok(value)'''
RMP_TAIL = '        rmp_from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))'
JSON_OK = '''        let value: T = serde_json::from_str(&text)
            .map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))?;
        Ok(value)'''
JSON_TAIL = '        serde_json::from_str(&text).map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))'
SLICE = '        rmp_serde::from_slice(&bytes).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))'
INLINE_DEPTH = '''        let mut de = rmp_serde::Deserializer::from_read_ref(&bytes);
        de.set_max_depth(32);
        T::deserialize(&mut de).map_err(|err| anyhow!("rmp_from_slice: {path}: {err}"))'''
CLOSURES = [(0x4773910, 163), (0x47739c0, 198), (0x4773b10, 115)]
USERS = '    println!("{}", model::ext_a::is(&path) | model::ext_b::is(&path) | model::ext_c::is(&path));' + chr(10)
VARIANTS = {
    'final': [],
    'tail_both': [(LIB, RMP_OK, RMP_TAIL), (LIB, JSON_OK, JSON_TAIL)],
    'tail_json': [(LIB, JSON_OK, JSON_TAIL)],
    'tail_rmp': [(LIB, RMP_OK, RMP_TAIL)],
    'from_slice': [(LIB, RMP_OK, SLICE), (LIB, JSON_OK, JSON_TAIL)],
    'inline_depth': [(LIB, RMP_OK, INLINE_DEPTH), (LIB, JSON_OK, JSON_TAIL)],
    'no_raw_value': [('model/Cargo.toml', ', features = ["raw_value"]', '')],
    'single_user': [('src/main.rs', USERS, '')],
    'no_io_conversion': [(LIB, '    io_into_anyhow::<u64>(path)', '    Ok(path.len() as u64)')],
    'no_other_users': [(LIB, '    serde_json::from_str(text).ok()', '    text.is_empty().then(Default::default)'),
                       (LIB, '    rmp_serde::from_slice(bytes).ok()', '    bytes.is_empty().then(Default::default)')],
    'cg4': [('Cargo.toml', 'codegen-units = 5', 'codegen-units = 4')],
    'cg6': [('Cargo.toml', 'codegen-units = 5', 'codegen-units = 6')],
    'cg16': [('Cargo.toml', 'codegen-units = 5', 'codegen-units = 16')],
}


def listing(binary, start, end):
    out = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn', f'--start-address={start}',
                          f'--stop-address={end}', str(binary)], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines()[7:]:
        line = re.sub(r'^ *[0-9a-f]+:\t', '', line)
        line = re.sub(r' *<[^>]*>', '', line)
        line = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', line)
        line = re.sub(r' *' + chr(35) + ' .*', '', line)
        line = re.sub(r'^(call|jmp|j[a-z]+) +[0-9a-f]+$', r'\1 L', line)
        if line.strip():
            rows.append(line)
    return rows


def main():
    work = Path(sys.argv[1]).resolve()
    names = sys.argv[2:] or list(VARIANTS)
    target = listing(NODE, 0x47735e0, 0x477390a)
    for name in names:
        tree = work / name
        shutil.rmtree(tree, ignore_errors=True)
        shutil.copytree(HERE, tree, ignore=shutil.ignore_patterns('target', '__pycache__'))
        for rel, old, new in VARIANTS[name]:
            text = (tree / rel).read_text()
            assert text.count(old) == 1, (name, rel)
            (tree / rel).write_text(text.replace(old, new))
        for rel in ('Cargo.toml', 'model/Cargo.toml', 'reload/Cargo.toml'):
            text = (tree / rel).read_text().replace('"../../../src/', f'"{ROOT}/src/').replace('"../../../../src/', f'"{ROOT}/src/')
            (tree / rel).write_text(text)
        env = dict(**__import__('os').environ, CARGO_TARGET_DIR=str(work / 'target'),
                   RUSTFLAGS='-C link-arg=-Wl,--emit-relocs')
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '--quiet'],
                       cwd=tree, env=env, check=True)
        binary = work / 'target/release/ip-config-reader'
        syms = subprocess.run(['nm', '-S', str(binary)], capture_output=True, text=True, check=True).stdout
        value, size = next((int(p[0], 16), int(p[1], 16)) for p in (l.split() for l in syms.splitlines())
                           if len(p) == 4 and p[3].startswith('_ZN5model14read_from_file17'))
        rebuilt = listing(binary, value, value + size)
        diff = sum(1 for l in difflib.ndiff(target, rebuilt) if l[:1] in '+-')
        closures = []
        rows = [(int(p[0], 16), int(p[1], 16)) for p in (l.split() for l in syms.splitlines())
                if len(p) == 4 and p[3].startswith('_ZN5model14read_from_file28')]
        for start, length in CLOSURES:
            native = listing(NODE, start, start + length)
            closures.append(min(sum(1 for l in difflib.ndiff(native, listing(binary, v, v + n)) if l[:1] in '+-')
                                for v, n in rows))
        print(f'{name}: bytes={size} target=810 differing_lines={diff} closure_lines={closures}')


if __name__ == '__main__':
    main()
