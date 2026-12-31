"""RE-009 static replay digest collector, including both callers and unwind."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-009-node115-abci-state-writer-copies'))
from record import Target, compare, functions, operands, require, sha
from dispatch import imports
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MANIFEST = 'research/work-items/RE-009-node115-abci-maintenance-identity/probe/Cargo.toml'
OUT = Path('work/abci-key-check')
EDGES = [
    ('4next17h', 0x513cef0), ('12handle_error', 0x64df498), ('_rjem_malloc', 0x64df480),
    ('4next17h', 0x513cef0), ('do_reserve_and_handle', 0x5963a10),
    ('12handle_error', 0x64df498), ('_rjem_sdallocx', 0x64df4a0), ('_Unwind_Resume', 0x63f0a50),
]
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30}


def run(cmd):
    print("+", *[str(a).replace(str(ROOT)+"/", "") for a in cmd], flush=True)
    subprocess.run(cmd, check=True)


def build():
    deps = OUT / 'release/deps'
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        run(['rustc', '+1.95.0', '--edition=2024', '--target', 'x86_64-unknown-linux-gnu',
             '-Copt-level=3', '-Ccodegen-units=16', '-Coverflow-checks=yes', '-Csave-temps',
             '-Clto=thin', '-Cllvm-args=-import-instr-limit=50', f'-Ldependency={deps}',
             '--extern', f'tikv_jemallocator={jem}', '--out-dir', tmp, HERE.relative_to(ROOT) / 'keys.rs'])
        paths = list(Path(tmp).glob('keys.keys.*.rcgu.o'))
        (name, code, fields), = functions(paths, 'spec_from_iter_nested')
        (_, _, refs), = functions(paths, '4keys7collect17h')
        require(len(refs) == 1 and refs[0][1] == name, 'probe does not use this collector')
        for p in paths:
            obj = unwind.Object(p.read_bytes())
            for names, section, offset, length in obj.functions():
                if name in names:
                    require(length == len(code) == 840, 'whole STT_FUNC')
                    return name, code, fields, obj.frame(section, offset)
    raise ValueError('missing collector')


def refs(t, a, code):
    return operands(t.disassemble(a, code), a, a + len(code))


def chain(t, recorder, prior, collector, tag):
    rb, pb = t.body(recorder), t.body(prior)
    require((len(rb), len(pb)) == (1491, 651), 'caller extents')
    r, p = refs(t, recorder, rb), refs(t, prior, pb)
    require(r[0x270][1] == prior and r[0x29a][1] == 0x64e4ea8, 'record edge')
    require(t.relative[0x64e4ea8] == 0x4524e40, 'report slot')
    require({off: dest for off, (_, dest) in p.items()} ==
            {0x51: 0x4d380a0, 0x94: 0x57f7210, 0x143: 0x64dfb50,
             0x1d1: 0x57f93d0, 0x26d: collector}, 'lookup or collector edge')
    checks = []
    for a, b, sites in [
        (recorder, rb, {0x26f: f'call {prior:#x}', 0x282: 'jo ' + hex(recorder+0x2b5),
                        0x293: f'mov edi, {tag:#x}', 0x2a3: 'shl rbx, 5'}),
        (prior, pb, {0x29: 'mov r12, qword ptr [rsi + 0x18]', 0x7c: 'mov r12, qword ptr [r15 + 0x18]',
                     0xdb: 'cmp r12, 1', 0xdf: 'jne ' + hex(prior+0x1a7),
                     0x17b: 'je ' + hex(prior+0x273), 0x1d5: 'test rax, rax',
                     0x1d8: 'je ' + hex(prior+0x273), 0x26c: f'call {collector:#x}',
                     0x273: 'mov qword ptr [rbx], rbp'}),
        (0x513cef0, t.body(0x513cef0), {0x1d4: 'shl rax, 5', 0x1db: 'add rax, 0x2c0',
                                       0x1e1: 'shl rdx, 6'})]:
        ins = {i.address-a: i.mnemonic + ' ' + i.op_str for i in t.disassemble(a, b)}
        for off, expected in sites.items():
            require(ins.get(off) == expected, (hex(a+off), ins.get(off), expected))
            checks.append([hex(a+off), expected])
    return dict(recorder=hex(recorder), prior=hex(prior), tag=tag, checks=checks,
                recorder_sha256=sha(rb), prior_sha256=sha(pb))


def measure(t, compiled):
    name, code, fields, frame = compiled
    image = unwind.Image(t.data)
    rows = [r for r, _ in fields]
    require(imports(t)[0x63f0a50] == '_Unwind_Resume', 'PLT')
    require(all(t.relative[a] == b for a, b in GOT.items()), 'allocator slots')
    for (row, sym), (token, dest) in zip(fields, EDGES, strict=True):
        require(token in sym and row['kind'] == (9 if dest in GOT else 4)
                and row['width'] == 4 and row['addend'] == -4, sym)
    records = []
    for recorder, prior, a, tag in [(0x5afadd0, 0x57c96c0, 0x5b71f70, 11),
                                    (0x5afa7f0, 0x57c9430, 0x5ba1640, 10)]:
        native = t.body(a)
        require(len(code) == len(native), 'FDE extent')
        cmp = compare(code, native, rows)
        require(cmp['relocation_qualified'] and not cmp['raw_equal'], 'body')
        expected = {r['offset']: dest for r, (_, dest) in zip(rows, EDGES, strict=True)}
        def bindings(body):
            return {k: dest for k, (ins, dest) in refs(t, a, body).items()}
        require(bindings(native) == expected, 'destinations')
        for off in expected:
            bad = bytearray(native)
            bad[off] ^= 1
            require(compare(code, bad, rows)['relocation_qualified'] and bindings(bad) != expected,
                    'operand mutation')
        bad = bytes([native[0] ^ 1]) + native[1:]
        require(not compare(code, bad, rows)['relocation_qualified'], 'opcode mutation')
        target = image.frame(a)
        require(unwind.differences(frame, target) == ['personality'] and
                frame['personality'] == 'rust_eh_personality' and
                target['personality'] == '0x5cad7b0', 'unwind')
        require(target['sites'] == [(0, 528, 0, 0), (528, 154, 802, 0), (682, 158, 0, 0)], 'LSDA')
        bad_sites = dict(frame, lsda=frame['lsda'][:13] + b'\x00' + frame['lsda'][14:])
        require('lsda' in unwind.differences(bad_sites, target), 'missing cleanup')
        link = chain(t, recorder, prior, a, tag)
        print(hex(a), len(code), 'raw', cmp['raw_equal_bytes'], 'qualified',
              cmp['equal_non_relocation_bytes'], '8 operands, opcode, cleanup controls passed')
        records.append(dict(start=a, end=a+len(code), target_body_sha256=sha(native),
                            comparison=cmp, chain=link, unwind=target))
    return code, dict(target_sha256=SHA, symbol=name, relocations=rows, source_unwind=frame,
                      references=[dict(symbol=s, dest=hex(d), relative=hex(GOT[d]) if d in GOT else None)
                                  for (_, s), (_, d) in zip(fields, EDGES)], records=records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node #115')
    print('RE-009 #3923', SHA, flush=True)
    run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--offline', '--locked',
         '--lib', '--manifest-path', MANIFEST, '--target-dir', OUT])
    first = build()
    require(first == build(), 'two builds disagree')
    code, doc = measure(t, first)
    raw = (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True) + '\n').encode()
    for filename, data in [('bodies.bin', code), ('census.json', raw)]:
        dest = HERE / filename
        if args.write:
            dest.write_bytes(data)
        require(dest.read_bytes() == data, filename)
        print(filename, sha(data))
