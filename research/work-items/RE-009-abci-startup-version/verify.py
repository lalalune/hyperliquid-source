"""RE-009 #3923. Compile only, no execution of captured binaries or probe."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items').resolve()
sys.path[:0] = [str(ITEMS / 'RE-009-node115-abci-state-writer-copies'), 'tools']
from record import Target, compare, operands, require, sha
from links import imports
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CHECK, FORMAT, DROP = 0x595aff0, 0x5966e00, 0x5955f30
KEY, LOCATION, TEMPLATE = 0x64b6818, 0x64b6778, 0x431d79
TEXT = b'#unexpected state hardfork version: \xc0\x1d, expected hardfork version: \xc0\0'
GOT = {0x64df4a0: 0x635de30, 0x64e0a98: 0x1689420, 0x64df4c0: 0x1680cab, 0x64df6e8: 0x141e3a0}
SYMBOLS = {
    0x59429e0: '5check4path', 0x50db530: '5check4read', 0x50d9c50: '5check7resolve',
    0x64df4a0: '_rjem_sdallocx', 0x64e0a98: 'num3impyNtB9_7Display3fmt',
    0x64df4c0: '16panic_in_cleanup', 0x63f0a50: '_Unwind_Resume',
    FORMAT: '5check10diagnostic', DROP: 'drop_in_place$LT$check..SignedIndexedUpload',
    0x5951ca0: 'drop_in_place$LT$serde_json..value..Value',
    0x64df6e8: '12format_inner', 0x4ece230: 'anyhow..Error$GT$3msg', 0x4ece1f0: 'anyhow..Error$GT$3msg',
}
REFS = {
    CHECK: [KEY, 0x59429e0, LOCATION, 0x50db530, 0x64df4a0, 0x50d9c50, 0x64e0a98,
            TEMPLATE, FORMAT, DROP, DROP, 0x64df4c0, 0x64df4a0, 0x63f0a50],
    FORMAT: [0x64df6e8, 0x4ece230, 0x4ece1f0],
    DROP: [0x5951ca0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4a0, 0x64df4a0, 0x63f0a50],
}


def dependencies(root):
    for name, manifest, package in [
        ('common', 'RE-009-node115-abci-state-writer-copies/probe', []),
        ('json', 'RE-008-alt-state-type-decoders/harness/state', ['-p', 'serde_json']),
    ]:
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j4',
                        '--manifest-path', ITEMS / manifest / 'Cargo.toml', '--target-dir', root / name,
                        *package], check=True)


def build(root, out, change=None):
    out.mkdir()
    src = (HERE / 'check.rs').read_text()
    if change:
        old, new = change
        require(src.count(old) == 1, old)
        src = src.replace(old, new)
    (out / 'check.rs').write_text(src)
    libs = []
    for name, packages in [('common', ['anyhow', 'tikv_jemallocator']), ('json', ['serde_json'])]:
        deps = root / name / 'release/deps'
        libs.extend(['-L', f'dependency={deps}'])
        for lib in packages:
            rlib, = deps.glob(f'lib{lib}-*.rlib')
            libs.extend(['--extern', f'{lib}={rlib}'])
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Ccodegen-units=1', '-Crelocation-model=pie', '-Csave-temps', '-Clto=thin',
                    '--crate-type=staticlib', *libs, 'check.rs'], cwd=out, check=True)
    path, = out.glob('check.check.*.rcgu.o')
    return unwind.Object(path.read_bytes())


def function(obj, a):
    name, sec, off, size = next((names[0], s, p, n) for names, s, p, n in obj.functions()
                               if ('check' in names if a == CHECK else SYMBOLS[a] in names[0]))
    body = obj.section(sec)
    require(off == 0 and len(body) == size, name)
    rows = [dict(offset=p, kind=k, addend=d, width=4) for p, (k, _, d) in sorted(obj.relocations(sec).items())]
    return name, sec, body, rows


def data_ref(t, obj, rel, va):
    sec, add = obj.place(rel)
    data = obj.section(sec)[add+4:]
    if va == TEMPLATE:
        require(data[:len(TEXT)] == TEXT == t.read(va, len(TEXT)), 'diagnostic literal')
        return dict(template=TEXT.hex())
    require(add == -4 and list(obj.relocations(sec)) == [0], 'data pointer')
    kind, idx, delta = obj.relocations(sec)[0]
    _, _, ref, pos, _ = obj.syms[idx]
    require(kind == 1 and data[:8] == bytes(8), 'R_X86_64_64')
    n, = struct.unpack_from('<Q', data, 8)
    literal = obj.section(ref)[pos+delta:pos+delta+n]
    if va == KEY:
        require(t.relative[va] == 0x9383c5 and data == t.read(va, 16)
                and literal == b'node_metadata' == t.read(t.relative[va], n), 'cache key')
        return dict(key=literal.decode(), address=hex(t.relative[va]))
    length, line, col = struct.unpack('<QII', t.read(va+8, 16))
    require(va == LOCATION and t.relative[va] == 0x43f60b and (line, col) == (97, 9)
            and t.read(t.relative[va], length) == b'base/src/data_cache.rs', 'native Location')
    row, column = struct.unpack_from('<II', data, 16)
    require(literal == b'check.rs' and (HERE / 'check.rs').read_text().splitlines()[row-1][column-1:]
            .startswith('std::panic::Location::caller()'), 'probe Location')
    return dict(source=f'check.rs:{row}:{column}', target='base/src/data_cache.rs:97:9', equal=False)


def bind(t, obj, a):
    name, sec, body, rows = function(obj, a)
    native = t.body(a)
    decoded = operands(t.disassemble(a, native), a, a+len(native))
    rels = obj.relocations(sec)
    require(set(decoded) == set(rels), 'operand coverage')
    seen, links = {}, []
    for p, va in zip(sorted(rels), REFS[a], strict=True):
        inst, effective = decoded[p]
        kind, idx, add = rels[p]
        label, _, dest, _, _ = obj.syms[idx]
        ref = obj.text(label) or obj.section_name(dest)
        require(effective == va and add == -4 and seen.setdefault(va, ref) == ref, hex(va))
        info = {}
        if va in (KEY, LOCATION, TEMPLATE):
            require(kind == 2 and inst.mnemonic == 'lea', ref)
            info = data_ref(t, obj, rels[p], va)
            ref = {KEY: 'cache key', LOCATION: 'caller location', TEMPLATE: 'diagnostic'}[va]
        else:
            require(SYMBOLS[va] in ref and kind == (9 if va in GOT else 4), ref)
            if va in GOT:
                require(t.relative[va] == GOT[va], ref)
                info['destination'] = hex(GOT[va])
            if kind == 4 and va != 0x63f0a50:
                require(dest and obj.section_name(dest).startswith('.text.'), ref)
                helper = obj.section(dest)
                actual = t.body(va)
                info.update(source_bytes=len(helper), target_bytes=len(actual))
                if va in (FORMAT, DROP):
                    require(dest == function(obj, va)[1], 'local helper section')
                if va in (0x4ece1f0, 0x4ece230):
                    require((len(helper),len(actual)) == ((51,51) if va == 0x4ece1f0 else (100,110)), ref)
        links.append(dict(offset=p, site=hex(inst.address), effective_va=hex(va), symbol=ref, **info))
    require(len(set(seen.values())) == len(seen), 'reference alias')
    return links


def trace(t):
    require(t.relative[0x64e7468] == CHECK and imports(t)[0x63f0a50] == '_Unwind_Resume', 'imports')
    for a, site in [(0x2af0660, 0x2af07ba), (0x2cbbbe0, 0x2cbc535)]:
        ins = {i.address: i for i in t.disassemble(a, t.body(a))}
        require(ins[site-8].op_str == 'rsi, qword ptr [r14 + 0x18]' and
                ins[site-4].op_str == 'edi, byte ptr [rbx + 0x22]' and
                bytes(ins[site].bytes) == b'\xff\x15' + struct.pack('<i', 0x64e7468-site-6), 'caller')
        print('caller', hex(a), hex(site), ins[site].bytes.hex(), 'via 0x64e7468')
    a = 0x57c3920
    adapter = {i.address: i.mnemonic+' '+i.op_str for i in t.disassemble(a, t.body(a))}
    for offset, inst in [
        (0xc, 'mov rbx, rdi'), (0x85, 'cmp r14, 2'), (0x89, 'jne 0x57c39d4'),
        (0x8b, 'lea rcx, [rsp + 0x10]'), (0x90, 'mov rdx, qword ptr [rcx + 0x20]'),
        (0x94, 'mov qword ptr [rbx + 0x30], rdx'), (0xa7, 'mov qword ptr [rbx + 8], rax'),
        (0xab, 'mov qword ptr [rbx], 0'),
    ]:
        require(adapter[a+offset] == inst, inst)
        print(hex(a+offset), inst)
    a = 0x50d9c50
    code = {i.address: i.mnemonic+' '+i.op_str for i in t.disassemble(a, t.body(a))}
    for site, instruction in [
        (0x50d9c61, 'mov qword ptr [rsp + 8], r8'), (0x50d9c66, 'mov qword ptr [rsp + 0x10], rcx'),
        (0x50d9c70, 'mov rbx, rdi'), (0x50d9f48, 'lea rdi, [rsp + 0x50]'),
        (0x50d9f55, 'call 0x57c3920'), (0x50d9f5f, 'cmp dword ptr [rsp + 0x50], 1'),
        (0x50d9f64, 'je 0x50d9ff0'), (0x50d9f6a, 'mov rax, qword ptr [rsp + 0x80]'),
        (0x50d9f72, 'mov qword ptr [rsp + 0x48], rax'), (0x50d9f90, 'cmp qword ptr [rsp + 0x10], 1'),
        (0x50d9f96, 'jne 0x50d9fa7'), (0x50d9fbf, 'mov rdx, qword ptr [rsp + 0x48]'),
        (0x50d9fc4, 'mov qword ptr [rbx + 0x30], rdx'), (0x50d9fd4, 'mov qword ptr [rbx], 0'),
    ]:
        require(code[site] == instruction, (hex(site), code[site]))
        print(hex(site), instruction)


def audit(t, image, obj, a, offset):
    name, sec, body, rows = function(obj, a)
    native = t.body(a)
    result = compare(body, native, rows)
    require(result['relocation_qualified'], result)
    links = bind(t, obj, a)
    source, target = obj.frame(sec, 0), image.frame(a)
    require((source['personality'], target['personality']) ==
            ((None, None) if a == FORMAT else ('rust_eh_personality', '0x5cad7b0')), 'personality')
    require(unwind.cause(dict(source, personality=target['personality']), target) == 'equal', 'unwind')
    print(hex(a), 'bytes', len(body), 'raw', result['raw_equal_bytes'],
          'outside fields', result['equal_non_relocation_bytes'], 'relocations', len(rows),
          'unwind equal, sites', len(source['sites'] or []))
    expected = bytearray(body)
    for row, link in zip(rows, links, strict=True):
        p = row['offset']
        struct.pack_into('<i', expected, p, int(link['effective_va'],16) - a - p + row['addend'])
    require(expected == native, 'placement')
    masks = {r['offset']+i for r in rows for i in range(4)}
    for p in range(len(body)):
        bad = bytearray(native)
        bad[p] ^= 1
        require(compare(body, bad, rows)['relocation_qualified'] == (p in masks) and bad != expected, p)
    print('rejected', len(body), 'one-bit mutations, including', len(masks), 'relocation bytes')
    if a == CHECK:
        matches = [v for v, f in t.fdes.items() if 0x4303b90 <= v < 0x6400000 and
                   f['end']-v == len(body) and compare(body, t.body(v), rows)['relocation_qualified']]
        require(matches == [CHECK], matches)
        print('unique in lane', hex(a), 'source location differs', links[2]['source'], links[2]['target'])
    return body, dict(start=a, end=a+len(native), fde=t.fdes[a], symbol=name, source_offset=offset,
                      source_body_sha256=sha(body), target_body_sha256=sha(native), comparison=result,
                      relocations=rows, bindings=links, source_frame=source, target_frame=target)


def replay(root, deps, t):
    image = unwind.Image(t.data)
    trace(t)
    left, right = [build(deps, root / d) for d in ('first', 'second')]
    data, records = b'', []
    for a in (CHECK, FORMAT, DROP):
        body, row = audit(t, image, left, a, len(data))
        symbol, sec, repeat, fields = function(right, a)
        require((repeat, fields, symbol, right.frame(sec,0), bind(t,right,a)) ==
                (body, row['relocations'], row['symbol'], row['source_frame'], row['bindings']), 'repeat')
        data += body
        records.append(row)
    print('two builds agree')
    controls = []
    for old, new, reason in [('!= expected', '== expected', 'code'),
                             ('chain, None', 'chain, Some(0)', 'code'),
                             ('node_metadata', 'node_artifact', 'cache key'),
                             ('expected hardfork', 'observed hardfork', 'diagnostic literal')]:
        obj = build(deps, root / str(len(controls)), (old,new))
        _, _, bad, fields = function(obj, CHECK)
        same = len(bad) == len(t.body(CHECK)) and compare(bad, t.body(CHECK), fields)['relocation_qualified']
        require(same == (reason != 'code'), reason)
        if same:
            try:
                bind(t, obj, CHECK)
            except (AssertionError, ValueError, RuntimeError) as e:
                require(reason in str(e), str(e))
            else:
                raise ValueError('wrong data accepted')
        print('rejected', old, '->', new, len(bad), 'bytes by', reason)
        controls.append(dict(old=old, new=new, reason=reason, size=len(bad), sha256=sha(bad)))
    return data, dict(target_sha256=SHA, source_sha256=sha((HERE/'check.rs').read_bytes()),
                      records=records[:1], uncredited_helpers=records[1:], controls=controls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--deps', type=Path)
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node #115')
    print('RE-009 #3923 node #115', SHA)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        if not args.deps:
            dependencies(root)
        body, report = replay(root, (args.deps or root).resolve(), t)
    for filename, content in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode())]:
        path = HERE / filename
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, filename)
        print(filename, sha(content))
