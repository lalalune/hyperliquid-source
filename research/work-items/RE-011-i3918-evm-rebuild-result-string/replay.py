#!/usr/bin/env python3
"""No-argument offline replay; capture is interpreted, never executed."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker34/result-string'
WORK.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / 'tools'))
import dex_registry_entry_stages_115 as eng
import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x57cf5d0, 0x57cf85a
VEC, INPUT, OUTPUT = 0x20000000, 0x21000000, 0x22000000

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(args, cwd=ROOT, **kw):
    return subprocess.run(args, cwd=cwd, text=True, capture_output=True, check=True, **kw)

def payload(n, unicode):
    b = bytearray((i * 73 + 19) & 127 for i in range(n))
    if unicode:
        for i in range(0, n - 1, 2):
            b[i:i+2] = b'\xc3\xa9'
    return bytes(b)

def oracle(image, case, coverage, synthetic=False):
    n, prefix, cap, unicode = case
    events = []
    def reserve(m, args):
        ptr, length, additional, align, size = args[:5]
        assert ptr == VEC and length == m.r64(VEC + 16)
        assert (align, size) == (1, 1)
        old = m.r64(VEC)
        assert old - length < additional
        events.append(['reserve', length, additional])
        m.w64(VEC, max(old * 2, length + additional, 8))
        m.regs[0] = 0
    def copy(m, args):
        dst, src, length = args[:3]
        assert src == INPUT and length == n
        assert dst == OUTPUT + m.r64(VEC + 16)
        assert m.r64(VEC) - m.r64(VEC + 16) >= length
        events.append(['copy', m.r64(VEC + 16), length])
        if not synthetic:
            m.poke(dst, m.peek(src, length))
        m.regs[0] = dst
    m = eng.Machine(image, {START}, {0x5963a10: reserve, 0x64df508: copy}, {}, coverage)
    for off, val in [(0, cap), (8, OUTPUT), (16, prefix)]:
        m.w64(VEC + off, val)
    m.poke(OUTPUT, b'q' * prefix)
    if not synthetic:
        m.poke(INPUT, payload(n, unicode))
    m.regs[7], m.regs[6], m.regs[2] = VEC, INPUT, n
    m.run(START)
    assert (m.regs[0], m.regs[2]) == (2, 0)
    size = m.r64(VEC + 16)
    shown = size - n if synthetic else size
    assert not n or events[-1] == ['copy', size - n, n]
    return f'{m.r64(VEC)}\t{m.peek(OUTPUT, shown).hex()}', events, size

def main():
    target = ROOT / 'artifacts/node/115/hl-node'
    data = target.read_bytes()
    assert sha(data) == SHA
    image = eng.Image(data)
    _, fdes, _ = fde_extents.fde_extents(data)
    assert any(f['start'] == START and f['end'] == END for f in fdes)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = image.read(START, END - START)
    insns = list(md.disasm(body, START))
    assert sum(i.size for i in insns) == END - START
    bounds = {i.address for i in insns}
    for i in insns:
        if i.mnemonic.startswith('j'):
            assert int(i.op_str, 16) in bounds
    caller_end = next(f['end'] for f in fdes if f['start'] == 0x531cd60)
    caller = list(md.disasm(image.read(0x531cd60, caller_end - 0x531cd60), 0x531cd60))
    xrefs = [dict(site=hex(i.address), raw=i.bytes.hex()) for i in caller if i.mnemonic == 'call' and i.op_str == hex(START)]
    assert len(xrefs) == 1
    with target.open('rb') as f:
        elf = ELFFile(f)
        sec = elf.get_section_by_name('.rela.dyn')
        rel = next(r for r in sec.iter_relocations() if r['r_offset'] == 0x64df508)
        name = elf.get_section(sec['sh_link']).get_symbol(rel['r_info_sym']).name
        assert (rel['r_info_type'], rel['r_addend'], name) == (6, 0, 'memcpy')
    cases = []
    for n in [0, 1, 2, 15, 30, 31, 32, 33, 254, 255, 256, 257, 65535, 65536, 65537]:
        for prefix in [0, 3]:
            for unicode in [0, 1]:
                for spare in [0, 1, 2, 3, 4, 5, n, n + 4, n + 5]:
                    cases.append((n, prefix, prefix + spare, unicode))
    cases = list(dict.fromkeys(cases))
    cover = set()
    rows = [oracle(image, case, cover) for case in cases]
    assert cover == bounds, [hex(x) for x in bounds - cover]
    expected = [row[0] for row in rows]
    stdin = ''.join(' '.join(map(str, case)) + '\n' for case in cases)
    src = ROOT / 'src/node115-read-precompile-result/src'
    mutants = {
        'fixstr-cutoff': ('if length < 32 {', 'if length <= 32 {'),
        'str8-cutoff': ('if length < 256 {', 'if length <= 256 {'),
        'length-endian': ('length.to_be_bytes()', 'length.to_le_bytes()'),
        'missing-payload': ('put(output, text.as_bytes());', 'put(output, &[]);'),
    }
    builds = {}
    for label in ['build-a', 'build-b', *mutants]:
        dest = WORK / label
        dest.mkdir(exist_ok=True)
        for source in src.glob('*.rs'):
            (dest / source.name).write_bytes(source.read_bytes())
        if label in mutants:
            old, new = mutants[label]
            path = dest / 'lib.rs'
            text = path.read_text(encoding="utf-8")
            assert text.count(old) == 1
            path.write_text(text.replace(old, new), encoding="utf-8")
        lib = dest / 'libnode115_read_precompile_result.rlib'
        run(['rustc', '--edition=2021', '--crate-type=rlib', '--crate-name=node115_read_precompile_result', '-C', 'opt-level=3', '--remap-path-prefix', f'{dest}=/recovered', str(dest / 'lib.rs'), '-o', str(lib)], cwd=dest)
        exe = dest / 'probe'
        run(['rustc', '--edition=2021', '-C', 'opt-level=3', str(PACKET / 'probe.rs'), '--extern', f'node115_read_precompile_result={lib}', '-o', str(exe)])
        got = run([str(exe)], input=stdin).stdout.splitlines()
        assert len(got) == len(expected)
        bad = [i for i, (a, b) in enumerate(zip(got, expected)) if a != b]
        if label in mutants:
            assert bad, label
        else:
            assert not bad, [(cases[i], got[i][:60], expected[i][:60]) for i in bad[:3]]
        builds[label] = dict(mismatches=len(bad), rlib_sha256=sha(lib.read_bytes()))
    assert builds['build-a']['rlib_sha256'] == builds['build-b']['rlib_sha256']
    # Scratch target corruption bypasses only the whole-file guard, not oracle behavior.
    assert image.read(0x57cf5de, 3) == bytes.fromhex('83fb20')
    corrupt = eng.PatchedImage(data, {0x57cf5e0: 33})
    assert oracle(corrupt, (32, 0, 100, 0), set())[0] != oracle(image, (32, 0, 100, 0), set())[0]
    large = []
    for low in [0, 31, 32, 255, 256, 65535, 65536]:
        n = 2**32 + low
        result, events, length = oracle(image, (n, 0, n + 16, 0), set(), synthetic=True)
        small = oracle(image, (low, 0, low + 16, 0), set())[0].split('\t')[1]
        header = result.split('\t')[1]
        assert header == (small[:-2 * low] if low else small)
        assert length == n + len(bytes.fromhex(header))
        large.append(dict(length=n, header=header, events=events, final_length=length))
    raw = ''.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() + '\n' for i in insns)
    (WORK / 'observations.txt').write_text(raw, encoding="utf-8")
    if (PACKET / 'observations.txt').exists():
        assert (PACKET / 'observations.txt').read_text(encoding="utf-8") == raw
    records = [dict(case=case, output_sha256=sha(bytes.fromhex(row[0].split('\t')[1])), capacity=int(row[0].split('\t')[0]), events=row[1]) for case, row in zip(cases, rows)]
    (WORK / 'cases.json').write_text(json.dumps(records, indent=2) + '\n', encoding="utf-8")
    result = dict(target_sha256=SHA, extent=[hex(START), hex(END)], body_sha256=sha(body), instructions=len(bounds), instructions_reached=len(cover), cases=len(cases), cases_sha256=sha(json.dumps(records, sort_keys=True).encode()), xrefs=xrefs, calls=[dict(site=hex(i.address), raw=i.bytes.hex(), target=i.op_str) for i in insns if i.mnemonic == 'call'], memcpy=dict(slot='0x64df508', relocation_type=6, symbol='memcpy', addend=0), builds=builds, synthetic_length_controls=large, target_corruption_rejected=True, compiler=run(['rustc', '--version']).stdout.strip(), capstone=capstone.__version__, sources={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [src / 'lib.rs', src / 'envelope.rs', PACKET / 'replay.py', PACKET / 'probe.rs', ROOT / 'tools/dex_registry_entry_stages_115.py', ROOT / 'tools/hip3_subrecord_helpers_115.py']})
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
