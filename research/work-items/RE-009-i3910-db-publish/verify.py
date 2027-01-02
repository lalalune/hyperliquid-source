#!/usr/bin/env python3
"""RE-009 #3910. Static checks of five shared publishing helpers on Linux #115."""
import argparse
import csv
import io
import json
from pathlib import Path
import re
import struct
import sys
from collections import defaultdict
from types import SimpleNamespace

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import byte_progress as bp
import unwind_compare_115 as uw
from byte_progress import digest, require
from place import Layout

sys.path.insert(0, str(uw.ROOT / 'research/work-items/RE-009-i3910-storage-owner-audit'))
import audit

START = dict(write_bytes_to_file=0x15024a0, copy_dir_with_options=0x15028f0, tmp_path=0x1502f90,
             touch=0x1505a50, copy_file=0x1505de0)
# Target FDE lengths and number of compiler relocations. No alignment or padding bytes.
EXPECTED = [(561, 19), (648, 22), (915, 29), (281, 8), (431, 16)]
CALLS = {
    'write_bytes_to_file': [0x1505b37, 0x422f532],
    'copy_dir_with_options': [0x4468379, 0x44684dc, 0x4468700],
    'tmp_path': [0x150252e, 0x153604c],
    'touch': [0x1692e90, 0x2ad9768, 0x446851e],
    'copy_file': [0x446860a],
}
PACKET = 'research/work-items/' + HERE.name
SHARD = HERE / 'storage-db-publish.json'
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIS.detail = True


def normalized(frame):
    return {k: (frame[k].hex() if isinstance(frame[k], bytes) else frame[k]) for k in uw.FIELDS}


def relocation(obj, at, rel):
    kind, ix, add = rel
    _, _, sec, base, size = obj.syms[ix]
    name = obj.text(obj.syms[ix][0]) or obj.section_name(sec)
    row = dict(offset=at, type=kind, addend=add, symbol=re.sub(r'\.llvm\.\d+$', '', name))
    if 'anon.' not in name:
        return row
    require(sec != 0 and add == -4, 'constant section symbol')
    data = obj.section(sec)
    if not size:
        require(not base, 'unexpected symbol offset')
        size = len(data)
    row['data_hex'] = data[base:base + size].hex()
    for pos, (t, i, extra) in sorted(obj.relocations(sec).items()):
        require(t == 1 and not base and not extra and data[pos:pos + 8] == bytes(8), 'nested pointer')
        _, _, ds, offset, _ = obj.syms[i]
        label = obj.text(obj.syms[i][0]) or obj.section_name(ds)
        entry = dict(offset=pos, symbol=label)
        if pos == 0:
            length, = struct.unpack_from('<Q', data, 8)
            entry['file'] = obj.section(ds)[offset:offset + length].decode('ascii')
        row.setdefault('pointers', []).append(entry)
    return row


def extract(deps):
    """Take complete STT_FUNC sections from the final ThinLTO ET_REL objects."""
    found = {}
    for path in sorted(deps.glob('app-*.base-*.rcgu.o')):
        obj = uw.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in START:
                module = '6marker' if name == 'touch' else '2fu'
                prefix = f'_ZN4base{module}{len(name)}{name}17h'
                if not any(symbol.startswith(prefix) for symbol in names):
                    continue
                require(name not in found and off == 0 and n == len(obj.section(sec)), 'whole unique STT_FUNC')
                rels = [relocation(obj, at, r) for at, r in sorted(obj.relocations(sec).items())]
                code, fields = obj.body(sec, off, n)
                require(fields == tuple((r['offset'], 4) for r in rels), 'one complete field per RELA')
                found[name] = code, dict(section=obj.section_name(sec), symbols=names,
                                         unwind=normalized(obj.frame(sec, off)), relocations=rels)
    require(set(found) == set(START), 'missing compiled function')
    return found


def neighbors(deps, image):
    """Extra probe specializations are reported separately and earn no window credit."""
    nearby = {'11ensure_dirs28_': 0x1500b90, '19write_bytes_to_file28_': 0x15026e0,
              '2fu2mv17h': 0x1502da0, '11sleep_retry11sleep_retry17h': 0x15612a0}
    for path in sorted(deps.glob('app-*.base-*.rcgu.o')):
        obj = uw.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for key, start in nearby.items():
                if not any(key in name for name in names):
                    continue
                body, fields = obj.body(sec, off, n)
                frame = image.frame(start)
                target = image.body(start, frame['range'])
                result = 'extent mismatch'
                if len(body) == len(target):
                    result = f'outside fields equal {uw.same_code(body, fields, target)}'
                print(f'Neighbor {names[0]} vs {start:#x} {n}/{len(target)} bytes, '
                      f'{result}, unwind {uw.cause(obj.frame(sec, off), frame)}')


def placed(layout, start, body, rels):
    """Apply real linker fields only. The linked code is unavailable to this step."""
    result, fields, bindings = bytearray(body), {}, []
    ins = list(DIS.disasm(body, start))
    require(sum(i.size for i in ins) == len(body), 'undecodable FDE tail')
    addresses = {i.address for i in ins}
    indirect = []
    for i in ins:
        if i.mnemonic.startswith('j'):
            require(i.operands[0].imm in addresses, 'nonlocal conditional or jump into instruction')
        if '[rip' in i.op_str:
            require(i.disp_size == 4 and i.mnemonic in ('lea', 'call', 'mov'), 'RIP-relative operand')
            fields[i.address - start + i.disp_offset] = 2 if i.mnemonic == 'lea' else 9
        elif i.mnemonic == 'call' and i.imm_size == 0:
            indirect.append(i.op_str)
        elif i.mnemonic == 'call':
            require(i.imm_size == 4, 'direct rel32')
            fields[i.address - start + i.imm_offset] = 4
    drops = ['qword ptr [rcx]'] + ['qword ptr [rax]'] * 3
    require(indirect == (drops if start == START['tmp_path'] else []), 'unexpected indirect call')
    require(list(fields.items()) == [(r['offset'], r['type']) for r in rels], 'ELF to instruction map')
    for r in rels:
        p = r['offset']
        require(body[p:p + 4] == bytes(4), 'nonzero addend bytes in ET_REL')
        resolution = layout.resolve(r)
        distance = resolution['destination'] + r['addend'] - (start + p)
        struct.pack_into('<i', result, p, distance)
        bindings.append(dict(offset=p, **resolution))
    return bytes(result), bindings


def owner_and_calls(t, layout):
    # Same first-party rule as the owner audit. Decode just the relevant FDE run.
    own = audit.own
    own._image = own.Image(t.data)
    sources = own._image.locations()
    graph = SimpleNamespace(files={}, callers=defaultdict(set))
    run = sorted((a, f['end']) for a, f in t.fdes.items() if audit.LOW <= a <= audit.HIGH)
    gap = 0
    for a, calls, _, refs, undecoded in own.decode(run):
        gap += undecoded
        files = sorted({sources[r] for r in refs if r in sources and sources[r].startswith(own.FIRST_PARTY)})
        if files:
            graph.files[a] = files
        for target in calls:
            graph.callers[target].add(a)
    count = audit.check_segment(graph)
    require(count == 83, 'unexpected base Location census')
    report = dict(first=hex(audit.LOW), last=hex(audit.HIGH), fdes=len(run),
                  first_party_location_fdes=count, undecoded_bytes=gap, functions={})
    for name, ips in CALLS.items():
        start = START[name]
        owner, rule, reason = audit.decide(graph, start, [])
        require((owner, rule) == ('foundation', 'base-segment'), 'unexpected owner')
        slot, rows = layout.got[start], []
        for ip in ips:
            a = max(x for x in t.fdes if x <= ip)
            require(ip < t.fdes[a]['end'], 'caller outside FDE')
            code = t.body(a, t.fdes[a]['end'] - a)
            i, = [x for x in DIS.disasm(code, a) if x.address == ip]
            require(bytes(i.bytes[:2]) == b'\xff\x15' and ip + i.size + i.disp == slot
                    and layout.relative[slot] == start, 'call and relative destination')
            rows.append(dict(caller=hex(a), call=hex(ip), bytes=bytes(i.bytes).hex(), slot=hex(slot)))
        report['functions'][name] = dict(owner=owner, rule=rule, basis=reason, witnesses=rows)
    return report


def shard_item(name, rec):
    return dict(id=f"node115-foundation-db-publish-{rec['start']:x}", component='foundation', target='node115',
                label=f"Foundation base::fu {name} ({rec['start']:#x})",
                start=rec['start'], end=rec['end'], target_body_sha256=rec['target_body_sha256'],
                source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, matching unwind record and independent ET_REL placement',
                evidence=PACKET + '/records.json',
                source=dict(path=PACKET + '/placed.bin', encoding='binary', offset=rec['source_offset'],
                            length=rec['end'] - rec['start'], body_sha256=rec['placed_body_sha256']))


def canonical(x):
    return (json.dumps(x, indent=2, sort_keys=True) + '\n').encode()


def compare(body, target, result, rels):
    stats = bp.compare(body, target, rels)
    require(stats['relocation_qualified'], 'unexpected non-relocation differences')
    require(result == target, 'linked reconstruction differs')
    return stats


def run(found, image):
    layout = Layout(image, START)
    unplaced, output, records, windows = bytearray(), bytearray(), [], []
    checks = io.StringIO()
    table = csv.writer(checks, delimiter='\t', lineterminator='\n')
    table.writerow(('address', 'ET_REL', 'target', 'instruction', 'operands'))
    for (name, start), (length, fields) in zip(START.items(), EXPECTED, strict=True):
        body, obj = found[name]
        rels = obj['relocations']
        require(len(body) == length and len(rels) == fields, 'unexpected compiler extent or field count')
        result, bindings = placed(layout, start, body, rels)
        frame = image.frame(start)
        require(frame['range'] == length and canonical(normalized(frame)) == canonical(obj['unwind']),
                'range, CIE, CFI, personality, LSDA and types')
        target = image.body(start, length)
        stats = compare(body, target, result, rels)
        for i in DIS.disasm(target, start):
            p = i.address - start
            table.writerow((hex(i.address), body[p:p + i.size].hex(), bytes(i.bytes).hex(), i.mnemonic, i.op_str))
        rec = dict(name=name, start=start, end=start + length, source_offset=len(unplaced),
                   target_body_sha256=digest(target), source_body_sha256=digest(body),
                   placed_body_sha256=digest(result), fde=frame['fde'], cie=frame['cie_va'],
                   lsda=frame['lsda_va'], comparison=stats, bindings=bindings, **obj)
        records.append(rec)
        windows.append(shard_item(name, rec))
        unplaced.extend(body)
        output.extend(result)
        print(f"{name} {start:#x} raw {stats['raw_equal_bytes']}/{length}, "
              f"{fields} relocations, {stats['non_relocation_bytes']} non-relocation bytes, "
              f"placed {length}/{length}, unwind equal")
    owners = owner_and_calls(image, layout)
    print('foundation base-segment', owners['first_party_location_fdes'], 'first-party Location FDEs,',
          sum(map(len, CALLS.values())), 'caller edges')
    evidence = dict(target=uw.SHA256, external_witnesses=layout.witnesses, registry=layout.registry,
                    ownership=owners, records=records)
    return {HERE / 'rebuilt.bin': unplaced, HERE / 'placed.bin': output, HERE / 'records.json': canonical(evidence),
            HERE / 'disassembly.tsv': checks.getvalue().encode(), SHARD: canonical(dict(schema_version=1, windows=windows))}


def saved():
    binary = (HERE / 'rebuilt.bin').read_bytes()
    rows = bp.loads_evidence((HERE / 'records.json').read_bytes())['records']
    result = {}
    for r in rows:
        offset = r['source_offset']
        result[r['name']] = binary[offset:offset + r['end'] - r['start']], {
            k: r[k] for k in ('symbols', 'section', 'unwind', 'relocations')}
    return result


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument('--objects', type=Path, help='fresh release/deps from build.sh')
    ap.add_argument('--record', action='store_true', help='write evidence from those objects')
    args = ap.parse_args()
    if args.record and not args.objects:
        ap.error('--record needs --objects')
    image = uw.load_target()
    if args.objects:
        neighbors(args.objects, image)
    for file, data in run(extract(args.objects) if args.objects else saved(), image).items():
        if args.record:
            file.write_bytes(data)
        else:
            require(file.read_bytes() == data, 'evidence changed: ' + file.name)
        print(file.name, digest(data))


if __name__ == '__main__':
    main()
