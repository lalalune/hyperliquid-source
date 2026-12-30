"""Static node #115 delay report row collector 0x477cb30. No binary execution."""
import argparse
import importlib.util
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
table = runpy.run_path(str(HERE.parent / 'RE-012-i3911-delay-table/check.py'))
Image, bp, elf, dest, cfi = (table[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi'))
require = bp.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x477cb30, 0x477d22c
GOT = {0x64e0b00: (0x1508b00, '8location8Location3key'),
       0x64df4a0: (0x635de30, '_rjem_sdallocx'),
       0x64df498: (0x141e264, 'raw_vec12handle_error'),
       0x64df480: (0x6355830, '_rjem_malloc'),
       0x64df508: ('memcpy', 'memcpy')}
DIRECT = {0x4787e90: 'do_reserve_and_handle', 0x4763bf0: 'RawIntoIter',
          0x477c420: 'drop_in_place', 0x63f0a50: '_Unwind_Resume'}
FIELDS = [(216, 0x64e0b00), (378, 0x64df4a0), (399, 0x64df498), (415, 0x64df480),
          (442, 0x64df508), (582, 0x64df498), (612, 0x64df480), (1053, 0x64e0b00),
          (1207, 0x64df480), (1238, 0x64df508), (1433, 0x4787e90), (1497, 0x64df4a0),
          (1618, 0x64df498), (1668, 0x64df4a0), (1709, 0x4763bf0), (1719, 0x477c420),
          (1727, 0x63f0a50), (1738, 0x4763bf0), (1746, 0x63f0a50), (1768, 0x64df4a0),
          (1776, 0x4763bf0), (1784, 0x63f0a50)]


def compare(node, build):
    require(bp.digest(node.data) == SHA and node.fdes[START]['end'] == END, 'target')
    caller = node.read(0x476be50, 10)
    require(caller[5] == 0xe8 and dest(caller, 0x476be50, 6) == START, 'delay report edge')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](build.data, build.secs) if k == 2 and n}
    va, = [a for a, (s, n) in funcs.items() if 'SpecFromIter' in s
           and n == END - START]
    name = funcs[va][0]
    require(build.fdes[va]['end'] == END - START + va, 'source symbol vs FDE')
    rel = list(struct.iter_unpack('<QQq', build.section('.rela.text')))
    fields = [dict(offset=o-va, kind=i & 0xffffffff, addend=a) for o, i, a in rel if va <= o < END-START+va]
    code, native = build.read(va, END-START), node.read(START, END-START)
    require([(f['offset'], f['kind'], f['addend']) for f in fields] ==
            [(o, 9 if t in GOT else 4, -4) for o, t in FIELDS], 'link fields')
    bindings = []
    for off, target in FIELDS:
        require(dest(native, START, off) == target, 'native edge')
        s = dest(code, va, off)
        if target in GOT:
            resolved, role = GOT[target]
            require(code[off-2:off] == native[off-2:off] == b'\xff\x15', 'indirect call')
            require(node.slots[target] == resolved, 'target GOT')
            got = build.slots[s]
            sym = got if isinstance(got, str) else funcs[got][0]
            item = dict(offset=off, target_slot=target, target=resolved, source_slot=s, symbol=sym)
        else:
            role = DIRECT[target]
            require(code[off-1] == native[off-1] == 0xe8, 'direct call')
            if role == '_Unwind_Resume':
                node.unwind(target)
                build.unwind(s)
                sym = '_Unwind_Resume'
            else:
                sym = funcs[s][0]
            item = dict(offset=off, target=target, source=s, symbol=sym)
        require(role in sym, 'callee role ' + sym)
        bindings.append(item)
    result = bp.compare(code, native, fields)
    require(result['relocation_qualified'], 'body')
    for i, byte in enumerate(native):
        bad = native[:i] + bytes([byte ^ 1]) + native[i+1:]
        require(not bp.compare(code, bad, fields)['relocation_qualified']
                or any(dest(bad, START, o) != t for o, t in FIELDS), 'accepted flip')
    t, s = cfi(node, START), cfi(build, va)
    require(t['cie'] == s['cie'] and t['sites'] == s['sites'] and len(t['sites']) > 0
            and s['program'].startswith(t['program'])
            and set(s['program'][len(t['program']):]) <= {'0'}, 'unwind')
    row = dict(start=START, end=END, component='transport', function='collect',
               source_offset=0, source_va=va, symbol=name, source_body_sha256=bp.digest(code),
               target_body_sha256=bp.digest(native), target_hex=native.hex(),
               comparison=result, relocations=fields, bindings=bindings,
               source_cfi=s, target_cfi=t, rejected_flips=len(native))
    return dict(target_sha256=SHA, records=[row], caller=dict(call=0x476be55,
                code=caller.hex())), code


def register(report):
    spec = importlib.util.spec_from_file_location('forwarders',
        HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'delay-collect'
    reg.LINK.FUNCTIONS = {'collect': (START, 'Writer delay report row collection (Vec from_iter over the drained ReadSite map)')}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    index = ROOT / 'research/byte-windows.json'
    indent_index = index.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if indent_index:
        index.write_text(json.dumps(json.loads(index.read_text(encoding="utf-8")), indent=2) + '\n', encoding="utf-8")
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + '\n', encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    print('RE-012 node115', SHA)
    for d in ('collect-a', 'collect-b'):
        report, code = compare(node, Image(ROOT / 'work' / d / 'release/report-rows'))
        for name, raw in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                          ('rebuilt.bin', code)]:
            if args.write and d == 'collect-a':
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name+' differs')
        c = report['records'][0]['comparison']
        print(d, hex(START), len(code), 'raw', c['raw_equal_bytes'], 'outside fields',
              c['equal_non_relocation_bytes'], '/', c['non_relocation_bytes'],
              len(FIELDS), 'bindings,', len(code), 'flips rejected')
    if args.register:
        register(report)
