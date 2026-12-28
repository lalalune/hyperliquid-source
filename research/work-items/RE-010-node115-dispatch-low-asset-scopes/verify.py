"""Static #115 asset-group selectors. Preserve linked bytes and check every edge."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-dispatch-low-vault-scope/verify.py'
spec = importlib.util.spec_from_file_location('vault_scope_115', BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
check, read, sha = v.check, v.read, v.sha
RESOLVE = HERE.parent / 'RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src'
# name, start, extent, callsite, table indices and relative field offsets
CASES = [
    ('asset_scope', 0x25e3b00, 323, 0x2bdba7c, [12,35,36,37,38,39,89], [53,174,249,305,313,319]),
    ('order', 0x25e4260, 548, 0x2bdb9a4, [14], [144,175,496,530,538,544]),
    ('batch', 0x25e4030, 548, 0x2bdb9ec, [2], [144,175,496,530,538,544]),
    ('cancel', 0x2608f40, 564, 0x2bdba40, [3], [160,192,512,546,554,560]),
    ('cloid', 0x250f3d0, 580, 0x2bdb9ce, [4], [176,207,528,562,570,576]),
]
ARMS = {2:0x2bdb9d8, 3:0x2bdba39, 4:0x2bdb9c7, 14:0x2bdb99d}
ASSETS = {12:64, 35:16, 36:80, 37:16, 38:32, 39:12, 89:88}
INSERT, DROP, RESUME, PANIC = [f[1:] for f in v.FIELDS]
CLASSIFY = (9, r'_ZN10classifier7resolve13asset_46aac0017h[0-9a-f]{16}E', 0x64e5b38, 558)
RELATIVE = {0x64e5b38:0x46aac00, 0x64df4c0:0x1680cab}


def expected(case):
    order = [CLASSIFY, DROP, INSERT] if case[0] == 'asset_scope' else [INSERT, CLASSIFY, DROP]
    return zip(case[-1], order + [DROP, RESUME, PANIC], strict=True)


def validate(case, body, base, fields, side):
    check(len(body) == case[2], 'extent')
    for field, (off, (kind, pattern, target, _)) in zip(fields, expected(case), strict=True):
        check((field['offset'],field['kind'],field['addend'],field['width']) == (off,kind,-4,4),
              'field definition')
        check(re.fullmatch(pattern, field['symbol']), 'wrong symbol')
        check(field['target_destination'] == target and
              v.dest(body, base, off, kind) == field[side + '_destination'], 'wrong destination')


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    funcs = [s for s in symbols.iter_symbols() if s['st_info']['type'] == 'STT_FUNC']
    rel = list(table.iter_relocations())
    records, data = [], b''
    for case in CASES:
        name, start, size, call, arms, offsets = case
        fn, = [s for s in funcs if s.name.startswith(f'_ZN5scope{len(name)}{name}17h')]
        base = fn['st_value']
        check(fn['st_size'] == size, 'function size')
        body = read(elf, base, size)
        rows = sorted((r['r_offset']-base, r) for r in rel if base <= r['r_offset'] < base+size)
        fields = []
        for (off, r), (_, (kind, pattern, target, length)) in zip(rows, expected(case), strict=True):
            sym = symbols.get_symbol(r['r_info_sym'])
            check(sym['st_size'] == length and re.fullmatch(pattern, sym.name), 'callee identity')
            address = v.dest(body, base, off, kind)
            field = dict(offset=off, kind=r['r_info_type'], width=4, addend=r['r_addend'],
                         symbol=sym.name, compiled_destination=address, target_destination=target)
            if not length:
                field['compiled_jump_slot'] = v.check_plt(elf, address)
            else:
                if kind == 9:
                    address = field['compiled_relative'] = v.got(elf, address)
                check(address == sym['st_value'], 'linked destination')
                field['compiled_callee_sha256'] = sha(read(elf, address, length))
                if target == 0x64e5b38:
                    # Independent body witness for the already registered RE-004 classifier.
                    sites = sorted(r['r_offset']-address for r in rel
                                   if address <= r['r_offset'] < address+length)
                    check(sites == [42,67,113,310,499,545,554], 'classifier relocation sites')
                    field['classifier_hex'] = read(elf,address,length).hex()
            fields.append(field)
        validate(case, body, base, fields, 'compiled')
        records.append(dict(name=name, start=start, end=start+size, compiled_start=base,
                            source_offset=len(data), source_body_sha256=sha(body), relocations=fields))
        data += body
    return records, data


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp+'/home', CARGO_TARGET_DIR=tmp+'/target')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        with open(tmp+'/target/release/scope', 'rb') as handle:
            return extract(ELFFile(handle))


def check_router(elf, case):
    name, start, _, call, indices, _ = case
    table = 0x60a1f0
    check(v.dest(read(elf,call,5), call, 1, 4) == start, 'router call')
    arms = []
    for index in indices:
        arm = table + struct.unpack('<i',read(elf,table+4*index,4))[0]
        if index in ASSETS:
            check(read(elf,arm,3) == bytes([0x8b,0x76,ASSETS[index]]), 'asset load')
            if arm+3 != call-3:
                op = read(elf, arm+3, 1)
                width, fmt = {b'\xeb':(1,'b'), b'\xe9':(4,'<i')}[op]
                rel = struct.unpack(fmt, read(elf, arm+4, width))[0]
                check(arm+4+width+rel == call-3, 'shared call branch')
        else:
            check(ARMS[index] == arm and arm < call <= arm+20, 'batch arm')
        arms.append(dict(index=index, block=arm))
    return arms


def controls(case, record, source, target):
    count = 0
    fields = record['relocations']
    for side, base, body in [('compiled',record['compiled_start'],source), ('target',case[1],target)]:
        for field in fields:
            bad = bytearray(body)
            bad[field['offset']] ^= 1
            try:
                validate(case, bad, base, fields, side)
            except ValueError as err:
                check(str(err) == 'wrong destination', 'control failed for unrelated reason')
                count += 1
            else:
                raise ValueError('redirected call accepted')
    bad = bytearray(source)
    bad[source.index(b'\x74\x01')] ^= 1
    check(not v.compare(bad, target, fields)['relocation_qualified'], 'spot error mutation')
    return count+1


def replay(elf, fdes, records, data):
    check(fdes[0x2bdb920] == 0x2bdba96, 'router extent')
    check(read(elf,0x2bdb934,7) == b'\x48\x8d\x0d'+struct.pack('<i',0x60a1f0-0x2bdb93b),
          'table reference')
    for slot, address in RELATIVE.items():
        check(v.got(elf,slot) == address, 'wrong target GOT entry')
    at = 0
    for case, record in zip(CASES, records, strict=True):
        name, start, size, call, _, _ = case
        check(fdes[start] == start+size and (record['name'],record['start'],record['end'],
              record['source_offset']) == (name,start,start+size,at), 'FDE and record bounds')
        source = data[at:at+size]
        at += size
        target = read(elf,start,size)
        fields = record['relocations']
        check(sha(source) == record['source_body_sha256'], 'source hash')
        validate(case, source, record['compiled_start'], fields, 'compiled')
        validate(case, target, start, fields, 'target')
        for field, (_, (_, _, addr, length)) in zip(fields, expected(case), strict=True):
            if not length:
                field['target_jump_slot'] = v.check_plt(elf,addr)
                continue
            if addr in RELATIVE:
                addr = field['target_relative'] = RELATIVE[addr]
            check(fdes[addr] == addr+length, 'callee extent')
            native = read(elf,addr,length)
            field['target_callee_sha256'] = sha(native)
            if addr == 0x46aac00:
                linked = bytes.fromhex(field['classifier_hex'])
                check(sha(linked) == field['compiled_callee_sha256'], 'classifier hash')
                sites = [42,67,113,310,499,545,554]
                check(len(linked) == length and all(a == b or any(o <= i < o+4 for o in sites)
                      for i,(a,b) in enumerate(zip(linked,native))), 'classifier witness')
        metrics = v.compare(source,target,fields)
        check(metrics['relocation_qualified'], 'non-relocation difference')
        record.update(metrics, target_body_sha256=sha(target), target_hex=target.hex(),
                      call=call, arms=check_router(elf,case))
        print(name, hex(start), size, 'raw', metrics['raw_equal_bytes'], 'outside fields',
              metrics['equal_non_relocation_bytes'], 'rejected', controls(case,record,source,target))
    check(at == len(data), 'trailing source bytes')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--rebuild',action='store_true')
    args = parser.parse_args()
    path, body = HERE/'records.json', HERE/'rebuilt.hex'
    if args.rebuild or args.write:
        records, data = build()
        check((records,data) == build(), 'two-build mismatch')
        print('Two fresh offline builds agree on all five linked bodies and destinations.')
    else:
        records = json.loads(path.read_text(encoding="utf-8"))['records']
        data = bytes.fromhex(body.read_text(encoding="utf-8"))
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'wrong node digest')
    print(HERE.name, v.SHA)
    fdes = {r['start']:r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        replay(ELFFile(handle),fdes,records,data)
    inputs = [HERE/p for p in ['main.rs','Cargo.toml','Cargo.lock','lib/lib.rs','lib/err.rs','lib/Cargo.toml']]
    inputs += [RESOLVE/p for p in ['meta.rs','dexes.rs','resolve.rs']] + [BASE]
    hashes = {str(p.relative_to(v.ROOT)): sha(p.read_bytes()) for p in inputs}
    result = dict(target_sha256=v.SHA, build=v.BUILD, inputs=hashes, records=records)
    text = json.dumps(result,indent=2)+'\n'
    if args.write:
        path.write_text(text, encoding="utf-8")
        body.write_text(data.hex()+'\n', encoding="utf-8")
    check(text == path.read_text(encoding="utf-8") and data.hex()+'\n' == body.read_text(encoding="utf-8"), 'packet drift')


if __name__ == '__main__':
    main()
