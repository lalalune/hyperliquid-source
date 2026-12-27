"""Static expiry unwind comparison; no code or identity credit."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT / 'research/work-items/RE-010-node115-agent-expiry-partial'
READER = ROOT / 'research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/verify.py'

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

u = load('expiry_unwind_reader', READER)
p = load('expiry_code_reader', PRIOR / 'verify.py')
SHA = p.SHA
START, SIZE = p.START, p.END - p.START

def digest(data):
    return hashlib.sha256(data).hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def lsda_raw(image, start):
    at = image.at(image.fdes[start]['lsda'])
    require(image.data[at:at + 2] == bytes([255, 155]), 'LSDA encoding')
    count, pos = u.uleb(image.data, at + 2)
    return image.data[at:pos + count].hex()

def changes(left, right):
    return [[i, j, a, b] for i, (x, y) in enumerate(zip(left, right))
            for j, (a, b) in enumerate(zip(x, y)) if a != b]

def validate(r):
    a, b = r['target'], r['compiled']
    require(a['cie'] == b['cie'], 'CIE mismatch')
    require(a['fde_instructions'] == b['fde_instructions'], 'CFA mismatch')
    require(len(a['lsda']['call_sites']) == len(b['lsda']['call_sites']) == 6, 'site count')
    require(changes(a['lsda']['call_sites'], b['lsda']['call_sites']) ==
            [[1, 1, 394, 396], [2, 0, 618, 620], [2, 1, 113, 111]], 'exception residue changed')
    require(a['lsda']['type_encoding'] == b['lsda']['type_encoding'] == 155, 'type encoding')
    require(a['lsda']['action_and_type_bytes'] == b['lsda']['action_and_type_bytes'] == 5, 'action extent')

def inspect(target, path):
    compiled = u.Image(path)
    (name, va, size), = [s for s in compiled.symbols if p.SYMBOL in s[0]]
    require(size == SIZE, 'compiled extent')
    body = compiled.data[compiled.at(va):compiled.at(va) + size]
    tb = target.data[target.at(START):target.at(START) + SIZE]
    secs = p.sections(compiled.data)
    ts = p.sections(target.data)
    ti, _ = p.stream(tb, START, target.data, ts)
    ci, _ = p.stream(body, va, compiled.data, secs, p.symbols(compiled.data, secs))
    require(len(ti) == len(ci) == 160, 'instruction count')
    swapped = [i for i, (x,y) in enumerate(zip(ti,ci)) if x != y]
    require(swapped == [34,42,78,83,97,101,106,108], 'register residue')
    require(all(ti[i][0] == ci[i][0] and ti[i][1] == p.swapped(ci[i][1]) for i in swapped), 'not register-only')
    r = dict(target=u.record(target, START, SIZE), compiled=u.record(compiled, va, size),
             target_lsda_hex=lsda_raw(target, START), compiled_lsda_hex=lsda_raw(compiled, va),
             target_hex=tb.hex(), compiled_hex=body.hex(), compiled_start=va,
             text_sha256=digest(p.table(compiled.data, secs, '.text')),
             register_swap_indexes=swapped)
    validate(r)
    return r

def controls(r):
    count = 0
    for side in ('target', 'compiled'):
        for field in ('fde_instructions',):
            raw = bytes.fromhex(r[side][field])
            for i in range(len(raw)):
                c = copy.deepcopy(r)
                data = bytearray(raw); data[i] ^= 1
                c[side][field] = data.hex()
                try: validate(c)
                except ValueError: count += 1
                else: raise ValueError('missed CFA corruption')
        for i in range(6):
            for j in range(4):
                c = copy.deepcopy(r); c[side]['lsda']['call_sites'][i][j] ^= 1
                try: validate(c)
                except ValueError: count += 1
                else: raise ValueError('missed exception corruption')
    return count

def build(directory):
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory), RUSTFLAGS='-C link-arg=-Wl,--emit-relocs')
    cmd = p.CARGO + ['--manifest-path', str(PRIOR / 'harness/Cargo.toml')]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    require(proc.returncode == 0, proc.stderr)
    print('offline build complete; --emit-relocs', flush=True)
    return directory / 'release' / p.BIN

def link_witness(path):
    """Reconstruct this fresh link from the pinned caller and named ELF relocations."""
    frozen = (PRIOR / 'body.bin').read_bytes()
    require(digest(frozen) == p.ARCHIVE_BODY, 'expiry caller archive')
    data = path.read_bytes()
    secs = p.sections(data)
    syms = p.symbols(data, secs)
    va, = [v for v, (name, size) in syms.items() if p.SYMBOL in name and size == SIZE]
    caller = p.linked_caller(frozen, data)
    require(p.read(data, secs, va, SIZE) == caller, 'expiry link operands')
    remove = p.remove_destination(caller, va, syms)
    p.check_remove(p.read(data, secs, remove, p.REMOVE_SIZE))

    # Five actual R_X86_64_PLT32 / R_X86_64_GOTPCREL fields, all with addend -4.
    panic = '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup'
    expected = {0x1b7: (4, -4, syms[remove][0]), 0x296: (9, -4, '_rjem_sdallocx'),
                0x2e9: (9, -4, panic), 0x31a: (4, -4, '_Unwind_Resume'), 0x320: (9, -4, panic)}
    with path.open('rb') as f:
        elf = u.ELFFile(f)
        text = elf.get_section_by_name('.text')
        rel = elf.get_section_by_name('.rela.text')
        require(rel and rel['sh_info'] == elf.get_section_index('.text'), 'expiry .rela.text')
        symbols = elf.get_section(rel['sh_link'])
        for row in rel.iter_relocations():
            off = row['r_offset'] - va
            if off in (0x1b7, 0x296, 0x2e9, 0x31a, 0x320):
                name = symbols.get_symbol(row['r_info_sym']).name
                require(expected.pop(off, None) == (row['r_info_type'], row['r_addend'], name),
                        'expiry relocation target')
        require(not expected, 'missing expiry relocation')
        return va, caller.hex(), digest(text.data())


def check_replay(r, *, links=None):
    # Both layouts must reproduce the same exception records.
    # Keep the first link verbatim.
    raw = (HERE / 'records.json').read_bytes()
    require(digest(raw) == 'f092bae2d5947f050e7ab553cfa3b7cc2a7e57e65e18cf1cb489d7c7a7fe6b5b',
            'archived unwind report')
    original = json.loads(raw)
    if links is not None:
        first, second = links
        require(first == second, 'expiry link drift')
        va, body, text = first
        original['comparison'].update(compiled_start=va, compiled_hex=body, text_sha256=text)
        require(r == original, 'fresh expiry unwind report drift')
        print('live expiry', hex(va), 'body', digest(bytes.fromhex(body)), 'text', text)
        return
    if r == original:
        return
    # The second body is the original RE-010 expiry probe body. Only its
    # five call displacements, link address and complete text hash differ.
    measured = original['comparison']
    body = bytes.fromhex(r['comparison']['compiled_hex'])
    require(digest(body) == '15d2ede6ca9a81c04f380d69f1f2882098d2f3a779c9b8f0d114e348a714c4d3',
            'unknown expiry body')
    old = bytes.fromhex(measured['compiled_hex'])
    require([i for i in range(SIZE) if old[i] != body[i]] ==
            [439, 440, 662, 663, 745, 746, 794, 795, 800, 801], 'unexpected call delta')
    measured.update(compiled_hex=body.hex(), compiled_start=207600,
                    text_sha256='5c9baa778381bddb6657361703c8ee0d9118273b64574f3c794a407b05710369')
    require(r == original, 'expiry unwind report drift')


EXPECTED_OFFLINE_LOG_SHA256 = 'bf12c0fb7cefc53e9b206219fa6de1318013cd0b7053e6d8cc19c60304883e4d'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--builds', type=Path, help='reuse two explicitly built first/second directories')
    args = parser.parse_args()
    require(digest(u.TARGET.read_bytes()) == SHA, 'target digest')
    target = u.Image(u.TARGET)
    require(target.fdes[START]['end'] == START + SIZE, 'target extent')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        paths = ([args.builds / n / 'release' / p.BIN for n in ('first','second')]
                 if args.builds else [build(Path(tmp) / n) for n in ('first','second')])
        a, b = [inspect(target, path) for path in paths]
        # Prebuilt probes still require a complete known historical profile.
        links = None if args.builds else [link_witness(path) for path in paths]
    require(a == b, 'two-build drift')
    r = dict(target_sha256=SHA, start=START, size=SIZE, builds=2,
             compiler=subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip(),
             eligible_for_registration=False, comparison=a, mutations_rejected=controls(a),
             source_hashes={str(f.relative_to(ROOT)):digest(f.read_bytes())
                            for f in sorted((PRIOR / 'harness').rglob('*')) if f.is_file()})
    require(r['compiler'] == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    if args.write:
        (HERE / 'records.json').write_text(json.dumps(r,indent=2)+'\n')
    else:
        check_replay(r, links=links)
    print(SHA, '804 bytes; 152/160 instructions equal; 8 register swaps')
    print('CIE and CFA equal; LSDA differs at 3 fields across 2 of 6 call-site rows')
    print('mutations rejected:',r['mutations_rejected'],'; no registration')

if __name__ == '__main__':
    main()
