"""Static node #115 delay report representation selection. No binary execution."""
import argparse
import capstone
import importlib.util
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / 'RE-012-i3911-b-write-sampling/verify.py'))
Image, bp, elf, dest = (prior[k] for k in ('Image', 'bp', 'elf', 'destination'))
require = bp.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x476be20, 0x476bf6c
# Displacement offset, native operand destination and expected linked symbol fragment.
EDGES = [
    (54, 0x477cb30, 'from_iter'), (94, 0x477c6b0, 'dedup_by'),
    (160, 0x4765cf0, 'BTreeMap'), (218, 0x476b700, 'shrink_to'),
    (265, 0x4768da0, 'insertion_sort_shift_left'), (281, 0x64eb170, 'driftsort_main'),
    (299, 0x476c640, 'vec_deque'), (307, 0x63f0a50, '_Unwind_Resume'),
    (320, 0x476c5c0, 'vec..Vec'), (328, 0x63f0a50, '_Unwind_Resume'),
]


def cfi(image, va):
    r = image.fdes[va]

    def entry(addr):
        size, = struct.unpack('<I', image.read(addr, 4))
        return image.read(addr+4, size)

    fde = entry(r['fde'])
    cie = entry(r['cie'])
    # FDE CIE delta, initial PC and range precede the augmentation.
    require(fde[12] == (0 if r['lsda'] is None else 4), 'unexpected FDE augmentation')
    if r['lsda'] is not None:
        require(cie[5:11] == b'zPLR\0\1' and cie[14] == 0x9b, 'personality encoding')
        cie = cie[:15] + cie[19:]  # indirect PC-relative personality pointer
    return dict(cie=cie.hex(), program=fde[13+fde[12]:].hex(), sites=image.sites(va))


def collector_diff(native, code, addr):
    """Diagnostic listing only. No byte credit or shared mask across unequal extents."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def listing(buf, base):
        ins = list(md.disasm(buf, base))
        require(sum(i.size for i in ins) == len(buf), 'partial collector decode')
        return [(i.address, i.mnemonic, '' if i.mnemonic.startswith('j')
                 or i.mnemonic == 'call' else i.op_str) for i in ins]

    target, source = listing(native, 0x477cb30), listing(code, addr)
    require(len(target) == 376 and len(source) == 375, 'collector instruction counts')
    missing, = [i for i in target if i[0] == 0x477ccf6]
    require(missing[1:] == ('mov', 'qword ptr [rsp + 0x18], r13'), 'named pointer store')
    diff = [(t, s) for t, s in zip([r for r in target if r != missing], source)
            if t[1:] != s[1:]]
    require(len(diff) == 1 and diff[0][0][1] == diff[0][1][1] == 'nop', 'padding')
    return dict(target_count=len(target), source_count=len(source),
                target_only=missing, padding=diff)



def location(node, build, collector, funcs, body):
    """Follow both collector call sites independently of the extent diagnostic."""
    start = 0x1508b00
    require(node.fdes[start]['end'] == 0x1508dff, 'formatter extent')
    va, = [a for a, (s, _) in funcs.items() if '8location8Location3key' in s]
    name, code, fields = body(va)
    native = node.read(start, 767)
    require(len(code) == len(native), 'formatter symbol')
    calls = []
    for pc, offset in [(0x477cc06, 216), (0x477cf4b, 1037)]:
        linked = collector['source'] + offset - 2
        for im, addr, callee in [(node, pc, start), (build, linked, va)]:
            call = im.read(addr, 6)
            slot = dest(call, addr, 2)
            require(call[:2] == b'\xff\x15' and im.slots[slot] == callee, 'location call')
            if im is node:
                require(slot == 0x64e0b00, 'location GOT')
            else:
                require(dict(offset=offset, kind=9, addend=-4) in collector['fields'],
                        'formatter GOTPCREL')
        calls.append(dict(target=pc, source=linked))
    # Every entry is a disp32 ending at next PC. 2 PC32, 9 GOTPCREL, 4 PLT32.
    edges = {
        68: 0x15ebbc0, 90: 0x15eb990, 102: 0x63fc0b0, 109: 0x434571,
        125: 0x64df6f0, 164: 0x64df498, 180: 0x64df480, 269: 0x451b60,
        277: 0x451f20, 401: 0x452670, 409: 0x4559f0, 649: 0x64df4a0,
        671: 0x465988, 678: 0x63fc298, 685: 0x63fc0e0, 701: 0x64df6a0,
        755: 0x64df4a0, 763: 0x63f0a50,
    }
    got = {
        0x64df6f0: (0x1680500, 'fmt5write'), 0x64df498: (0x141e264, 'handle_error'),
        0x64df480: (0x6355830, '_rjem_malloc'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
        0x64df6a0: (0x1680c30, 'unwrap_failed'),
    }
    constants = {109: bytes.fromhex('c0013ac000'), 269: b'/'*16, 277: b':'*16,
                 401: b'/'*8, 409: b':'*8,
                 671: b'a Display implementation returned an error unexpectedly'}
    addends = {68: 28284, 90: 28316, 102: 820, 671: 14609, 678: 892, 685: 868}
    require(fields == [dict(offset=o, kind=9 if t in got else 4 if o == 763 else 2,
                            addend=addends.get(o, -4)) for o, t in edges.items()], 'link fields')
    linked = {o: dest(code, va, o) for o in edges}
    require(linked[649] == linked[755], 'deallocator alias')
    bindings = []

    def dependency(t, s, role):
        sym, rebuilt, rel = body(s)
        require(role in sym, 'formatter dependency '+sym)
        target = node.read(t, node.fdes[t]['end']-t)
        item = dict(target=t, source=s, symbol=sym, target_size=len(target),
                    source_size=len(rebuilt), fields=rel, target_sha256=bp.digest(target),
                    source_sha256=bp.digest(rebuilt))
        if len(target) == len(rebuilt):
            item['comparison'] = bp.compare(rebuilt, target, rel)
        return item

    for o, t in edges.items():
        s = linked[o]
        item = dict(offset=o, target=t, source=s)
        if t in got:
            addr, role = got[t]
            require(node.slots[t] == addr, 'GOT role')
            item['helper'] = dependency(addr, build.slots[s], role)
        elif o in constants:
            data = constants[o]
            require(node.read(t, len(data)) == build.read(s, len(data)) == data, 'literal')
            item['hex'] = data.hex()
        elif o in (68, 90):
            cb = dependency(t, s, 'Display')
            require(cb['comparison']['relocation_qualified'], 'Display callback')
            item['helper'] = cb
        elif o in (102, 678):
            header = struct.pack('<QQ', 24, 8) if o == 102 else struct.pack('<QQ', 0, 1)
            require(node.read(t+8, 16) == build.read(s+8, 16) == header, 'vtable layout')
            item['size_align'] = list(struct.unpack('<QQ', header))
            if o == 678:
                for im, a in [(node, t), (build, s)]:
                    require(im.read(a, 8) == bytes(8) and a not in im.slots, 'null drop')
            methods = ([(0, 0x150c570, 'string..String'), (24, 0x14fca90, 'write_str'),
                        (32, 0x14fc980, 'write_char'), (40, 0x150bab0, 'write_fmt')]
                       if o == 102 else [(24, 0x14fc960, 'Debug')])
            item['vtable'] = []
            for off, addr, role in methods:
                require(node.slots[t+off] == addr, 'vtable target')
                item['vtable'].append(dict(slot=off, **dependency(addr, build.slots[s+off], role)))
        elif o == 685:
            path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs'
            for im, a in [(node, t), (build, s)]:
                require(im.read(a+8, 16) == struct.pack('<QII', len(path), 2916, 14)
                        and im.read(im.slots[a], len(path)) == path, 'panic site')
            item['location'] = [path.decode(), 2916, 14]
        else:
            require(o == 763, 'unknown edge')
            item.update(target_slot=node.unwind(t), source_slot=build.unwind(s))
        bindings.append(item)

    def matches(buf):
        return (all(dest(buf, start, o) == t for o, t in edges.items())
                and bp.compare(code, buf, fields)['relocation_qualified'])

    require(matches(native), 'formatter code')
    for i, b in enumerate(native):
        require(not matches(native[:i]+bytes([b ^ 1])+native[i+1:]), 'formatter corruption')
    t, s = cfi(node, start), cfi(build, va)
    require(t['cie'] == s['cie'] and t['sites'] == s['sites'] and len(t['sites']) == 4
            and s['program'] == t['program']+'00000000', 'formatter unwind')
    return dict(start=start, end=start+767, source=va, symbol=name, calls=calls,
                source_hex=code.hex(), target_hex=native.hex(), relocations=fields,
                comparison=bp.compare(code, native, fields), bindings=bindings,
                source_sha256=bp.digest(code), target_sha256=bp.digest(native),
                target_cfi=t, source_cfi=s, rejected_flips=len(native))


def compare(node, build):
    require(bp.digest(node.data) == SHA and node.fdes[START]['end'] == END, 'target')
    caller = node.read(0x477198b, 10)
    require(caller[:6].hex() == '488d742418e8' and dest(caller, 0x477198b, 6) == START,
            'drain edge')
    symbols = elf['symtab'](build.data, build.secs)
    funcs = {a: (s, n) for s, k, _, a, n in symbols if k == 2 and n}
    va, = [a for a, (s, _) in funcs.items() if '11report_rows5build17h' in s]
    rel = list(struct.iter_unpack('<QQq', build.section('.rela.text')))

    def body(addr):
        name, n = funcs[addr]
        require(build.fdes[addr]['end'] == addr+n, 'source symbol vs FDE')
        fields = [dict(offset=o-addr, kind=i & 0xffffffff, addend=add)
                  for o, i, add in rel if addr <= o < addr+n]
        return name, build.read(addr, n), fields

    def helper(t, a, role):
        name, code, fields = body(a)
        require(role in name, 'wrong helper '+name)
        native = node.read(t, node.fdes[t]['end']-t)
        row = dict(target=t, source=a, symbol=name, target_size=len(native),
                   source_size=len(code), target_sha256=bp.digest(native),
                   source_sha256=bp.digest(code), source_hex=code.hex(), fields=fields)
        if t == 0x477cb30:
            require(len(native) == 1788 and len(code) == 1772, 'collector control')
            return dict(row, status='extent mismatch', diagnostic=collector_diff(native, code, a))
        require(len(native) == len(code), 'helper extent')
        result = bp.compare(code, native, fields)
        require(result['relocation_qualified'], 'helper instructions '+role)
        return dict(row, comparison=result, status='instruction comparison only',
                    target_cfi=cfi(node, t), source_cfi=cfi(build, a))

    name, code, fields = body(va)
    native = node.read(START, END-START)
    require(len(code) == len(native) and len(fields) == len(EDGES), 'extent/count')
    bindings, helpers = [], []
    for r, (off, target, role) in zip(fields, EDGES):
        indirect = role == 'driftsort_main'
        add = {299: 0xf11c, 320: 0xf24c}.get(off, -4)
        require(r == dict(offset=off, kind=9 if indirect else 4, addend=add), 'relocation')
        if add != -4:
            require(build.secs['.text']['addr']+add+4 == dest(code, va, off),
                    'section-relative cleanup')
        require(code[off-2:off] == b'\xff\x15' if indirect else code[off-1] == 0xe8, 'call')
        source = dest(code, va, off)
        require(dest(native, START, off) == target, 'native edge')
        bindings.append(dict(offset=off, target=target, source=source, role=role))
        if role == '_Unwind_Resume':
            node.unwind(target)
            build.unwind(source)
        elif indirect:
            require(node.slots[target] == 0x476cbd0, 'driftsort slot')
            helpers.append(helper(node.slots[target], build.slots[source], role))
        else:
            helpers.append(helper(target, source, role))
    result = bp.compare(code, native, fields)
    require(result['relocation_qualified'], 'body')
    for i, byte in enumerate(native):
        bad = native[:i] + bytes([byte ^ 1]) + native[i+1:]
        require(not bp.compare(code, bad, fields)['relocation_qualified']
                or any(dest(bad, START, o) != t for o, t, _ in EDGES), 'accepted flip')
    t, s = cfi(node, START), cfi(build, va)
    require(t['cie'] == s['cie'] and t['sites'] == s['sites'] and len(t['sites']) == 6
            and s['program'] == t['program']+'00000000', 'unwind')
    row = dict(start=START, end=END, component='transport', function='table',
               source_offset=0, source_va=va, symbol=name, source_body_sha256=bp.digest(code),
               target_body_sha256=bp.digest(native), target_hex=native.hex(),
               comparison=result, relocations=fields, bindings=bindings,
               source_cfi=s, target_cfi=t, rejected_flips=len(native))
    return dict(target_sha256=SHA, records=[row], caller=dict(call=0x4771990,
                code=caller.hex()), helpers=helpers,
                formatter=location(node, build, helpers[0], funcs, body)), code


def register(report):
    spec = importlib.util.spec_from_file_location('forwarders',
        HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'delay-table'
    reg.LINK.FUNCTIONS = {'table': (START, 'Writer delay table construction and representation selection')}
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
    for d in ('table-a', 'table-b'):
        report, code = compare(node, Image(ROOT / 'work' / d / 'release/report-rows'))
        for name, raw in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                          ('rebuilt.bin', code)]:
            if args.write and d == 'table-a':
                (HERE / name).write_bytes(raw)
            require((HERE / name).read_bytes() == raw, name+' differs')
        print(d, hex(START), len(code), 'raw', report['records'][0]['comparison']['raw_equal_bytes'], '10 bindings, 332 flips rejected')
        print(d, '0x1508b00', 767, 'raw', report['formatter']['comparison']['raw_equal_bytes'],
              '18 bindings, 767 flips rejected')
    if args.register:
        register(report)
