"""Static checks (default) and optional clean-room rebuild comparison for the
node #115 EVM-state RocksDB open at 0x4524660 (1,147 B; owned_db_home/rocks_db).

No captured binary is executed. --rebuild compiles model/ against rust-rocksdb
0.21.0 (librocksdb-sys bindings only: ROCKSDB_LIB_DIR points at an empty
archive and unresolved C symbols are ignored at link) with rustc +1.95.0,
ThinLTO, codegen-units=256, opt-level=3, overflow-checks, and reports the
comparison. It claims a match only when size and every normalized line agree.
"""
from __future__ import annotations

import argparse, difflib, glob, hashlib, importlib.util, os, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BIN = REPO / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x4524660, 0x47B
CORE_START = 0x57C6530
STRINGS = {
    0x7A0590: b'no entry found for key',
    0x944435: b'Could not create RocksDB block based options',
    0x4578E0: b'Could not create RocksDB options',
    0x7D3CA8: b'called `Result::unwrap()` on an `Err` value',
}
GOT = {0x64EAB28: 0x5D34B20, 0x64EAB30: 0x5D35250, 0x64EAB38: 0x5D35AE0, 0x64EAB40: 0x5D34C40,
       0x64E6C58: 0x5D35660, 0x64E7378: 0x5D34C50, 0x64EAB48: 0x5D34C60, 0x64EAB50: 0x5D356E0,
       0x64E4FB8: 0x5D35930, 0x64EAB58: 0x5D35410}
SETTERS = {0x5D34C40: bytes.fromhex('f30f1efa48897758c3'),
           0x5D34C50: bytes.fromhex('f30f1efa4084f60f9507c3'),
           0x5D34C60: bytes.fromhex('f30f1efa4889b7a8040000c3')}
SELECT = ['and r14b,0x1', 'mov rax,r15', 'shr rax,0x36', 'setne cl', 'shl r15,0xa', 'test r14b,r14b',
          None, 'cmovne rdi,r15', 'mov rax,rdi', 'shr rax,0x2c', 'setne al', 'test r14b,cl']


def load():
    d = BIN.read_bytes()
    assert hashlib.sha256(d).hexdigest() == SHA, 'target digest mismatch'
    phoff = struct.unpack_from('<Q', d, 0x20)[0]; n = struct.unpack_from('<H', d, 0x38)[0]
    segs = []
    for i in range(n):
        t, _f, off, va, _pa, fs, _ms, _al = struct.unpack_from('<IIQQQQQQ', d, phoff + i * 56)
        if t == 1:
            segs.append((va, off, fs))
    rel = {}
    out = subprocess.run(['readelf', '-rW', str(BIN)], capture_output=True, text=True, check=True).stdout
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[2] == 'R_X86_64_RELATIVE':
            rel[int(p[0], 16)] = int(p[3], 16)

    def rd(va, k):
        for v, o, fs in segs:
            if v <= va < v + fs:
                return d[o + va - v:o + va - v + k]
        raise KeyError(hex(va))
    return rd, rel


def norm(text):
    res = []
    for ln in text.splitlines():
        m = re.match(r'^\s*[0-9a-f]+:\t(.*)$', ln)
        if not m:
            continue
        s = re.sub(r'<[^>]*>', '', m.group(1)); s = re.sub(r'#.*$', '', s)
        s = re.sub(r'rip\+0x[0-9a-f]+', 'rip+X', s)
        s = re.sub(r'^(j[a-z]+|call)\s+(0x)?[0-9a-f]+\s*$', r'\1 L', s)
        res.append(re.sub(r'\s+', ' ', s).strip())
    return res


def target_text(start, size):
    return norm(subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', '--start-address=' + hex(start),
                                '--stop-address=' + hex(start + size), str(BIN)], capture_output=True, text=True, check=True).stdout)


def static_checks():
    rd, rel = load()
    tsv = REPO / 'work/index/node-115-fde.tsv'
    fde_state = 'not checked (run make fde-index)'
    if tsv.exists():
        fde = {}
        for ln in tsv.read_text().splitlines()[1:]:
            p = ln.split('\t'); fde[int(p[0], 16)] = int(p[1], 16)
        assert fde.get(START) == START + SIZE, 'FDE extent'
        fde_state = 'checked'
    for va, s in STRINGS.items():
        assert rd(va, len(s)) == s, hex(va)
    for slot, tgt in GOT.items():
        assert rel.get(slot) == tgt, ('GOT', hex(slot))
    for va, b in SETTERS.items():
        assert rd(va, len(b)) == b, ('setter', hex(va))
    t = target_text(START, SIZE)
    assert len(t) == 264, len(t)
    assert rd(0x452470C, 5) == b'\xe8' + struct.pack('<i', 0x44699C0 - 0x4524711), 'direct guard call'
    i = t.index('and r14b,0x1')
    assert [x for x, w in zip(t[i:i + 12], SELECT) if w is not None] == [w for w in SELECT if w], 'select shape'
    assert t[i + 6] == 'mov edi,0x800' and 'shl rdi,0x14' in t[i:i + 20]
    c = target_text(CORE_START, 0x57C70B4 - CORE_START)
    j = c.index('and r14b,0x1')
    assert c[j + 6] == 'mov edi,0x4000' and c[j + 7] == 'cmovne rdi,r15', 'core open shares the select with a 16 GiB default'
    for imm in ('mov esi,0x4000', 'mov esi,0x8000000', 'mov esi,0x1', 'mov edi,0x18', 'mov esi,0x2c', 'mov esi,0x20', 'mov esi,0x2b', 'mov esi,0x16'):
        assert imm in t, imm
    print('STATIC PASS: 0x4524660 FDE extent ' + fde_state + '; 4 rodata messages; 10 GOT slots and 3 setter bodies '
          '(+0x58 block_size, +0 create_if_missing, +0x4a8); direct guard call to 0x44699c0; '
          'cache select 2 GiB here and 16 GiB at 0x57c6530')
    return t


def rebuild(base):
    work = REPO / 'work/RE-009-node115-evm-state-open-rebuild'
    ws = work / 'ws'
    def fix(t): return re.sub(r'^(\s*)@\[', r'\1#[', t, flags=re.M)
    for c in ('dbt', 'app'):
        (ws / c / 'src').mkdir(parents=True, exist_ok=True)
    (work / 'emptylib').mkdir(parents=True, exist_ok=True)
    subprocess.run(['ar', 'rc', str(work / 'emptylib/librocksdb.a')], check=True)
    (ws / 'Cargo.toml').write_text('[workspace]\nmembers = ["dbt", "app"]\nresolver = "2"\n\n[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\ncodegen-units = 256\n')
    (ws / 'dbt/Cargo.toml').write_text('[package]\nname = "dbt"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nrocksdb = { version = "=0.21.0", default-features = false }\n')
    (ws / 'app/Cargo.toml').write_text('[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ndbt = { path = "../dbt" }\ntikv-jemallocator = "=0.6.0"\n')
    (ws / 'dbt/src/lib.rs').write_text(fix((HERE / 'model/lib.rs.in').read_text()))
    (ws / 'app/src/main.rs').write_text(fix((HERE / 'model/main.rs.in').read_text()))
    deps = ws / 'target/release/deps'
    for o in glob.glob(str(deps / 'app-*.o')):
        os.unlink(o)
    env = dict(os.environ, CARGO_TARGET_DIR=str(ws / 'target'), ROCKSDB_LIB_DIR=str(work / 'emptylib'), ROCKSDB_STATIC='1',
               RUSTFLAGS='-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--manifest-path', str(ws / 'Cargo.toml')], env=env, check=True, capture_output=True)
    spec = importlib.util.spec_from_file_location('w2', REPO / 'research/work-items/RE-009-node115-storage-abci-logic-wave2-byte-matches/verify.py')
    w2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(w2)
    for o in sorted(glob.glob(str(deps / 'app-*.rcgu.o'))):
        for sym, (cb, _rels) in w2.parse_obj_sections(Path(o).read_bytes()).items():
            if 'open_evm' not in sym:
                continue
            (work / 'c.bin').write_bytes(cb)
            c = norm(subprocess.run(['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64', '-M', 'intel', '--no-show-raw-insn', str(work / 'c.bin')], capture_output=True, text=True, check=True).stdout)
            def chg(a, b): return sum(1 for x in difflib.unified_diff(a, b, n=0, lineterm='') if x[:1] in '+-' and not x.startswith(('+++', '---')))
            def slots(v): return [re.sub(r'\[rsp(\+0x[0-9a-f]+)?\]', '[rsp+S]', re.sub(r'mov rdi,rsp', 'lea rdi,[rsp+S]', x)) for x in v]
            print('REBUILD: %d B vs %d B target; %d vs %d insns; %d changed normalized lines; %d after masking stack-slot offsets; match=%s'
                  % (len(cb), SIZE, len(c), len(base), chg(base, c), chg(slots(base), slots(c)), len(cb) == SIZE and chg(base, c) == 0))
            return
    sys.exit('rebuild: open_evm symbol not found')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    b = static_checks()
    if a.rebuild:
        rebuild(b)
