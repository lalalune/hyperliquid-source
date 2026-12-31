"""RE-001 #3906. Check the empty voter map and its distinct 72-byte control."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

VA, CONTROL = 0x3755170, 0x3752080
SHRINK = {VA: 0x456af10, CONTROL: 0x456b8d0}
RESUME = 0x63f0a50


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, site, dest in [(0x40b2660, 0x40b2914, 0x3ca7450), (0x3ca7450, 0x3ca7682, VA)]:
        assert (site, 5, 'call', hex(dest)) in md.disasm_lite(target.body(a), a)
        print(hex(a), hex(site), 'call', hex(dest), flush=True)
    for off, text in [(0x5a4, b'vks'), (0x9d1, b'hvs')]:
        p = 0x40b2660 + off
        assert t.read(p, 3) == bytes.fromhex('488d05')
        addr = p + 7 + struct.unpack('<i', t.read(p+3, 4))[0]
        assert t.read(addr, 3) == text
        print(hex(p), hex(addr), text.decode(), flush=True)
    for va, shift, scale in [(VA, 2, 2), (CONTROL, 3, 8)]:
        ins = {p-va: (op, args) for p, _, op, args in md.disasm_lite(target.body(va), va)}
        assert ins[0x20] == ('cmp', 'byte ptr [rsp], 0')
        assert ins[0x24] == ('je', hex(va+0x2d))
        assert ins[0x32] == ('jne', hex(va+0x51))
        assert ins[0xe5] == ('shl', f'rax, {shift}')
        assert ins[0xe9] == ('lea', f'rsi, [rax + rax*{scale}]')
        print(hex(va), 'drop stride', (1 << shift) * (1 + scale), flush=True)
    assert target.plt_import(RESUME) == '_Unwind_Resume'


def resolve(t, va, code, rel):
    result = []
    expected = [0x3f479f0, 0x430a870, SHRINK[va], 0x79dce8, 0x46f3240, 0x635de30, RESUME]
    for r, typ, want in zip(rel, [4, 4, 4, 2, 4, 9, 4], expected, strict=True):
        off = r['offset']
        assert r['type'] == typ and r['addend'] == -4
        dest = va + off + 4 + struct.unpack_from('<i', code, off)[0]
        if typ == 9:
            assert dest == 0x64df4a0
        actual = t.rel[dest] if typ == 9 else dest
        assert actual == want
        assert typ == 2 or want == RESUME or want in t.fde
        result.append([hex(dest), hex(want)])
    return result


def extract(directory):
    rows, functions = {}, {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('niche_rows-*.rcgu.o')):
        if '.niche_rows.' not in path.name:
            continue
        obj = census.Obj(path)
        for fn in obj.funcs:
            s = fn[0]
            functions[s] = obj, fn
            if all(term in s for term in ('4Rows', 'visit_map', 'NoVoter')):
                va = VA if 'chrono' in s else CONTROL
                assert va not in rows
                rows[va] = obj, fn
    return rows, functions


def prior_control(directory, target):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    prior, = [fn for path in deps.glob('niche_rows-*.niche_rows.*.rcgu.o')
              for fn in census.Obj(path).funcs
              if all(name in fn[0] for name in ('NoVoter', 'MapVisitor', 'visit_map', 'chrono'))]
    diff = census.byte_progress.compare(prior[1], target.body(VA), census.rows_for(prior))
    assert len(prior[1]) == 253 and diff['non_relocation_difference_offsets'] == [35, 36]
    print('prior', digest(prior[1]), prior[1][32:38].hex(), 'differences', [35, 36], flush=True)
    return prior[1]


def compare(t, target, frames, directory, previous):
    rows, functions = extract(directory)
    checks = {}
    for va in [CONTROL, VA]:
        obj, fn = rows[va]
        body, code = fn[1], target.body(va)
        assert len(body) == len(code) == 253
        rel = census.rows_for(fn)
        status = census.byte_progress.compare(body, code, rel)
        assert status['relocation_qualified']
        _, bad, data = census.operand_check(t, obj, fn, va)
        assert not bad and data == [b'duplicate key']
        bindings = resolve(t, va, code, rel)
        symbol, = census.demangle([fn[0]])
        assert ('NaiveDateTime' if va == VA else '[u64; 9: usize]') in symbol
        frame, = [f for f in frames if f['start'] == va]
        assert frame['end'] == va + len(body)
        table = unwind(t, frame, obj, fn)
        helpers, names = {}, []
        for r, (_, typ, sym, _), (_, dst) in zip(rel, fn[2], bindings, strict=True):
            r.pop('symbol')
            if typ == 2:
                names.append('duplicate key')
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            if name in functions:
                owner, helper = functions[name]
                dest = int(dst, 16)
                actual = target.body(dest)
                info = dict(compiled=len(helper[1]), target=len(actual))
                if len(actual) == len(helper[1]):
                    diff = census.byte_progress.compare(helper[1], actual, census.rows_for(helper))
                    info.update(qualified=diff['relocation_qualified'], raw=diff['raw_equal_bytes'],
                                operand_errors=census.operand_check(t, owner, helper, dest)[1])
                helpers[dst] = info
        names = census.demangle(names)
        for term, name in zip(['has_next_key', 'deserialize_enum', 'shrink_to', 'duplicate key',
                               'custom', '_rjem_sdallocx', '_Unwind_Resume'], names, strict=True):
            assert term in name
        assert 'NoVoter' in names[1] and 'NoVoter' in names[2]
        for address in [SHRINK[va], 0x3f479f0, 0x46f3240]:
            check = helpers[hex(address)]
            assert check['qualified'] and not check['operand_errors']
        checks[va] = dict(start=va, end=frame['end'], symbol='Layout representative '+symbol,
                          component='foundation', dependency=None, offset=0, bindings=bindings,
                          names=names, relocations=rel, body_sha256=digest(body),
                          target_body_sha256=digest(code), exception_table=table, helper_checks=helpers,
                          **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **status)
        print(hex(va), status['raw_equal_bytes'], status['equal_non_relocation_bytes'], helpers, flush=True)
    # The previous 253-byte near miss used a different comparison and condition code.
    assert body[0x20:0x26] == bytes.fromhex('803c24007407')
    assert previous[0x20:0x26] == bytes.fromhex('803c24017507')
    for wrong in [previous, rows[CONTROL][1][1], t.read(VA+1, len(body))]:
        assert not census.byte_progress.compare(wrong, code, rel)['relocation_qualified']
    for r in rel:
        changed = bytearray(code)
        changed[r['offset']] ^= 1
        assert census.byte_progress.compare(body, changed, rel)['relocation_qualified']
        try:
            resolve(t, VA, changed, rel)
        except AssertionError:
            continue
        raise AssertionError('undetected operand change')
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=status['raw_equal_bytes'], windows=[checks[VA]], control=checks[CONTROL])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--prior', required=True, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in SHRINK:
            assert cies[f['cie']]['personality_slot'] == 0x64efa28
    previous = prior_control(args.prior, target)
    first, second = [compare(t, target, frames, d, previous) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data), flush=True)
    census.HERE = HERE
    census.verify()
    print('verified two builds, FDE, LSDA, opcode, shift, tag, stride and seven binding controls', flush=True)
