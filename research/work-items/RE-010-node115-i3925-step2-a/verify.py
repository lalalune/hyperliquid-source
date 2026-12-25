#!/usr/bin/env python3
"""MIT. RE-010 / #3925. Predict the action 31 wrapper with its entire FDE withheld."""
import argparse
from collections import defaultdict
import io
import json
import struct
import sys

sys.dont_write_bytecode = True

import capstone as cs
from elftools.elf.elffile import ELFFile

from rebuild import (BASE, HERE, ORIG, PRIOR, RENAME, ROOT, W, build, check, inputs, sha)

sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2c03970, 0x2c03ec2
GROWTH = W / 'RE-001-node115-reserve-growth'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def load(p):
    return json.loads(p.read_bytes())


def encode(d):
    return (json.dumps(d, indent=2, sort_keys=True) + '\n').encode()


def norm(body, fields):
    b = bytearray(body)
    end = 0
    for r in fields:
        i = r['offset']
        check(end <= i <= len(b)-4 and r['addend'] == -4 and r.get('width', 4) == 4, 'field')
        b[i:i+4] = bytes(4)
        end = i+4
    return bytes(b)


def decode(body, start):
    ops = list(MD.disasm(body, start))
    check(sum(i.size for i in ops) == len(body), 'incomplete disassembly')
    starts = {i.address for i in ops}
    for i in ops:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                  'nonlocal or misaligned branch')
    return ops


def field_sites(root):
    body = bytes.fromhex(root['body'])
    fields = root['fields']
    check(body == norm(body, fields), 'nonzero compiler addend in text')
    ops = decode(body, 0)
    refs = {}
    for op in ops:
        if op.mnemonic == 'call' and op.operands[0].type == cs.CS_OP_IMM:
            check(op.imm_size == 4, 'direct call width')
            refs[op.address + op.imm_offset] = (4, op.address)
        elif any(k.type == cs.CS_OP_MEM and k.mem.base == cs.x86.X86_REG_RIP
                 for k in op.operands):
            check(op.disp_size == 4 and op.mnemonic in ('call', 'lea'), 'RIP field')
            refs[op.address + op.disp_offset] = (9 if op.mnemonic == 'call' else 2, op.address)
    check({i: pair[0] for i, pair in refs.items()} ==
          {r['offset']: r['kind'] for r in fields}, 'compiler relocation class/position')
    return {i: pair[1] for i, pair in refs.items()}


def linked(body, base, off):
    return base + off + 4 + struct.unpack_from('<i', body, off)[0]


class Image:
    def __init__(self, data):
        elf = ELFFile(io.BytesIO(data))
        self.regions = {}
        for name in ['.text', '.rodata', '.data.rel.ro', '.got', '.plt', '.eh_frame',
                     '.gcc_except_table']:
            sec = elf.get_section_by_name(name)
            self.regions[name] = (sec['sh_addr'], sec.data(), sec['sh_offset'])
        check(self.get(START, END-START) == bytes(END-START), 'caller visible')
        _, frames = eh_frame_records(data)
        self.frames = {r['start']: r for r in frames}
        check(len(self.frames) == len(frames), 'ambiguous FDE')
        self.by_size = defaultdict(list)
        for r in frames:
            a, b = r['start'], r['end']
            if (b <= START or a >= END) and self.contains('.text', a, b-a):
                self.by_size[b-a].append(a)
        self.dyn = {}
        for name in ('.rela.dyn', '.rela.plt'):
            section = elf.get_section_by_name(name)
            symbols = elf.get_section(section['sh_link'])
            for va, info, add in struct.iter_unpack('<QQq', section.data()):
                kind = info & 0xffffffff
                if kind == 8:
                    self.dyn[va] = (kind, add)
                elif kind in (6, 7):
                    self.dyn[va] = (kind, symbols.get_symbol(info >> 32).name)

    def contains(self, name, a, n):
        start, data, _ = self.regions[name]
        return start <= a <= start + len(data) - n

    def get(self, a, n, name='.text'):
        start, data, _ = self.regions[name]
        check(self.contains(name, a, n), f'outside {name} at {a:#x}')
        return data[a-start:a-start+n]

    def hits(self, body, fields):
        check(body == norm(body, fields), 'object contains linked values')
        return sorted(a for a in self.by_size[len(body)]
                      if norm(self.get(a, len(body)), fields) == body)

    def slot(self, va):
        slot, = [a for a, pair in self.dyn.items()
                 if pair == (8, va) and self.contains('.got', a, 8)]
        return slot

    def map_locations(self):
        result = []
        for a, (kind, val) in self.dyn.items():
            if kind != 8 or not self.contains('.data.rel.ro', a, 24):
                continue
            length, line, col = struct.unpack('<QII', self.get(a+8, 16, '.data.rel.ro'))
            if (line, col) == (762, 26) and self.contains('.rodata', val, length):
                if self.get(val, length, '.rodata').endswith(b'z_vendor/indexmap/src/map.rs'):
                    result.append(a)
        return sorted(result)


def dependency(image, symbol):
    row, = [r for r in load(GROWTH / 'comparison.json')['records'] if r['symbol'] == symbol]
    offset, n = row['offset'], row['length']
    body = (GROWTH / 'linked.bin').read_bytes()[offset:offset+n]
    check(sha(body) == row['linked_sha256'], 'reserve-growth body')
    va, = image.hits(body, [])
    return dict(symbol=symbol, va=va, length=n, sha256=sha(body), slot=image.slot(va))


def predict(image, run):
    roots = run['roots']
    sub = roots['sub']
    sites = field_sites(sub)
    links = defaultdict(list)
    report = {}
    for key in ('nop', 'claim', 'stream'):
        root = roots[key]
        peer_sites = field_sites(root)
        obj = bytes.fromhex(root['body'])
        hits = image.hits(obj, root['fields'])
        check(hits, key + ' missing')
        report[key] = hits
        for va in hits:
            peer = image.get(va, len(obj))
            for r in root['fields']:
                i = r['offset']
                links[(r['kind'], r['symbol'])].append(
                    dict(peer=key, start=va, site=va+peer_sites[i], dest=linked(peer, va, i)))

    # Identify a writer without using the rename packet's caller xref or placed bytes.
    prev = load(RENAME / 'records.json')['records'][0]
    old = (RENAME / 'object.bin').read_bytes()[:640]
    check(sha(old) == prev['object_sha256'] and len(prev['fields']) == 7, 'writer object')
    writer, = image.hits(old, prev['fields'])
    slot = image.slot(writer)
    check(sha(image.get(writer, len(old))) == prev['placed_sha256'], 'writer placement')
    report['writer'] = dict(fde=image.frames[writer], slot=slot, object_sha256=sha(old),
                            excluded_offsets=[r['offset'] for r in prev['fields']])
    report['map_locations'] = image.map_locations()
    check(len(report['map_locations']) == 5 and run['location']['line'] == 697 and
          run['location']['column'] == 26, 'Location candidates')
    body = bytearray.fromhex(sub['body'])
    check(len(body) == END-START and len(sites) == 17, 'caller extent')
    bindings = []
    for r in sub['fields']:
        i, sym, kind = r['offset'], r['symbol'], r['kind']
        peers = links[kind, sym]
        if peers:
            dest, = {p['dest'] for p in peers}
            rule = 'identical relocation type and symbol in disjoint rebuilt callers'
            if kind == 2:
                check(dest in report['map_locations'] and len(peers) >= 3, 'Location consensus')
        elif 'boundary3sub17h' in sym and kind == 9:
            dest = slot
            rule = 'unique masked writer FDE and unique GOT RELATIVE'
        elif '7raw_vec12handle_error' in sym and kind == 9:
            growth = dependency(image, sym)
            report['raw_vec'] = growth
            dest = growth['slot']
            rule = 'exact reserve-growth helper and unique GOT RELATIVE'
        else:
            raise ValueError('unbound ' + sym)
        if kind == 9:
            check(image.contains('.got', dest, 8), 'outside GOT')
            typ, value = image.dyn[dest]
            check((typ == 8 and value in image.frames) or (typ == 6 and value == sym),
                  'dynamic binding')
        elif kind == 4 and sym == '_Unwind_Resume':
            stub = image.get(dest, 6, '.plt')
            check(stub[:2] == b'\xff\x25' and image.dyn[linked(stub, dest, 2)] == (7, sym), 'resume')
        elif kind == 4:
            check(dest in image.frames, 'direct FDE')
        else:
            check(kind == 2, 'unexpected relocation')
        disp = dest + r['addend'] - (START + i)
        struct.pack_into('<i', body, i, disp)
        bindings.append(dict(**r, site=START+sites[i], destination=dest, displacement=disp,
                             dynamic=image.dyn.get(dest), rule=rule, peers=peers))
    check([r['offset'] for r in bindings if not r['peers']] == [1175, 1328], 'unshared fields')
    # Negative control for the historical Vec clone's failure symbol.
    old_sym, = [r['symbol'] for r in roots['stream']['fields'] if '18handle_alloc_error' in r['symbol']]
    report['alloc'] = dependency(image, old_sym)
    check(report['raw_vec']['slot'] != report['alloc']['slot'], 'conflated failure symbols')
    return bytes(body), bindings, report


def unwind(image, root, lookup):
    from fde_extents import uleb

    def sites(va, obj):
        address = image.frames[va]['lsda']
        data = image.get(address, len(obj), '.gcc_except_table')
        check(obj == data and data[0] == 255, 'LSDA bytes')
        pos = 2
        if data[1] != 255:
            check(data[1] == 0x9b, 'unexpected type table')
            _, pos = uleb(data, pos, len(data))
        check(data[pos] == 1, 'call-site encoding')
        size, pos = uleb(data, pos+1, len(data))
        end = pos + size
        rows = []
        while pos < end:
            record = []
            for _ in range(4):
                v, pos = uleb(data, pos, end)
                record.append(v)
            start, length, pad, action = record
            rows.append([va+start, va+start+length, va+pad if pad else 0, action])
        return dict(address=address, table=data.hex(), sites=rows)

    caller = sites(START, bytes.fromhex(root['lsda']))
    prior = load(RENAME / 'records.json')['records'][0]
    writer = sites(lookup, bytes.fromhex(prior['unwind']['lsda']))
    for table, pc, width, expected in [(caller, 0x2c03e05, 6, 0),
                                        (writer, 0x366b0fe, 5, 0x366b329),
                                        (writer, 0x366b1e7, 5, 0x366b324)]:
        row, = [r for r in table['sites'] if r[0] <= pc and pc+width <= r[1]]
        check(row[2:] == [expected, 0], 'cleanup range')
    return dict(caller=caller, writer=writer)


def controls(target, placed, fields, proof, alternatives):
    def exact(b):
        return len(b) == END - START and b == target

    check(exact(placed), 'positive control')
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        check(not exact(bad), 'text mutation')
    for bad in (placed[1:], placed[:-1], placed+b'\x00', placed[1:]+placed[:1], *alternatives):
        check(not exact(bad), 'extent or shift control')
    wrong = [(r['offset'], r['destination']+8) for r in fields]
    wrong += [(1299, a) for a in proof['map_locations']
              if a != linked(placed, START, 1299)]
    wrong += [(1328, proof['alloc']['slot']), (1175, proof['writer']['slot']-8)]
    for off, dest in wrong:
        bad = bytearray(placed)
        struct.pack_into('<i', bad, off, dest-START-off-4)
        check(norm(bad, fields) == norm(target, fields) and not exact(bad), 'masked redirect')
    return dict(low_bit_flips_rejected=len(placed), boundary_rejections=4,
                rejected_compiler_lengths=list(map(len, alternatives)),
                masked_redirects_rejected_after_placement=wrong)


def candidate(prior, placed, record):
    prefix = str(HERE.relative_to(ROOT))
    row = {k: prior[k] for k in ('id', 'label', 'component', 'target', 'start', 'end',
                                'target_body_sha256')}
    row.update(source_kind='first-party clean-room rebuild',
               source=dict(path=prefix+'/placed.bin', encoding='binary', offset=0,
                           length=len(placed), body_sha256=sha(placed)),
               boundary_basis='Complete #115 FDE and typed Rust STT_FUNC, caller withheld, '
                              '17 compiler fields placed, LSDA checked',
               evidence=prefix+'/records.json', relocations=None, prior_candidate=prior)
    return dict(schema_version=1, windows=[row],
                targets={'node115': dict(path='artifacts/node/115/hl-node', sha256=NODE)},
                evidence_sha256={row['evidence']: sha(record), row['source']['path']: sha(placed)})


def verify(runs):
    from byte_progress import compare
    data = bytearray((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    check(sha(data) == NODE, 'not #115')
    file = ELFFile(io.BytesIO(data))
    text = file.get_section_by_name('.text')
    offset = text['sh_offset'] + START - text['sh_addr']
    n = END-START
    raw = bytes(data[offset:offset+n])
    data[offset:offset+n] = bytes(n)
    del file, text
    image = Image(data)
    del data
    check(image.frames[START]['end'] == END, 'wrong target bounds')
    entry = 0x2bdad2f
    call = image.get(entry, 5)
    check(call[0] == 0xe8 and linked(call, entry, 1) == START, 'router call')
    run = runs['first']
    root = run['roots']['sub']
    obj = bytes.fromhex(root['body'])
    placed, fields, proof = predict(image, run)
    check(placed == raw, 'unmasked placement failed')
    writer = proof['writer']['fde']['start']
    check(writer == 0x366b0d0, 'writer identity')
    check([linked(raw, START, r['offset']) for r in fields] ==
          [r['destination'] for r in fields], 'field round trip')
    # Pinned predecessor comparisons enter only after all predictions.
    previous = load(HERE / 'prior.json')
    check((previous['start'], previous['end'], previous['target_body_sha256']) ==
          (START, END, sha(raw)), 'historical shard')
    prior = load(PRIOR / 'comparison.json')['records'][4]
    check(prior['id'] == previous['id'] and prior['start'] == START, 'wave1 row')
    a = prior['source_offset']
    old = (PRIOR / 'placed.bin').read_bytes()[a:a+n]
    check(sha(old) == previous['source']['body_sha256'] == prior['source_body_sha256'],
          'historical source')
    check(obj == bytes.fromhex((ORIG / 'rebuilt.hex').read_text()), 'previous compiler bytes')
    old_fields = load(ORIG / 'records.json')['builds'][0]['relocations']
    old_alloc, = [r for r in old_fields if r['offset'] == 1328]
    check(old_alloc['symbol'] == proof['alloc']['symbol'], 'old error path symbol')
    check(int(old_alloc['destination'], 16) == proof['raw_vec']['slot'] and
          int(old_alloc['linked'], 16) == proof['raw_vec']['va'], 'historical error target')
    missed = prior['relocations']
    check([r['offset'] for r in missed] == [1175, 1299] and norm(placed, missed) == old,
          'historical difference outside residual fields')
    comparisons = dict(object=compare(obj, raw, fields), prior=compare(old, raw, missed),
                       placed=compare(placed, raw, []))
    check([v['raw_equal_bytes'] for v in comparisons.values()] == [1296, 1354, 1362],
          'comparison metrics')
    negative = controls(raw, placed, fields, proof,
                        [bytes.fromhex(runs[k]['roots']['sub']['body']) for k in ('clone', 'boxed')])
    tables = unwind(image, root, writer)
    ops = decode(raw, START)
    rows = ['va\tbytes\tmnemonic\toperands'] + [
        f"{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str or '-'}" for i in ops]
    record = encode(dict(task=HERE.name, issue=3925, base=BASE, target_sha256=NODE,
                         frame=image.frames[START], file_offset=offset, instructions=len(ops),
                         router_call=dict(va=entry, bytes=call.hex()), bindings=fields, witnesses=proof,
                         comparisons=comparisons, controls=negative, unwind=tables, builds=runs,
                         inputs=inputs(), prior_failure_symbol=old_alloc['symbol']))
    print(f'caller [{START:#x},{END:#x}) {len(ops)} instructions, file offset {offset:#x}')
    for r in fields:
        if r['offset'] in (1175, 1299, 1328):
            print(f"+{r['offset']} at {r['site']:#x} -> {r['destination']:#x} -> {r['dynamic'][1]:#x}")
    print('object 1296/1362, outside relocations 1294/1294, prior 1354/1362, placed 1362/1362')
    print('placed SHA-256', sha(placed))
    print('caller LSDA matches, no local pad at writer call, writer pads 0x366b329 and 0x366b324')
    print(f"rejected {negative['low_bit_flips_rejected']} text flips, 4 boundary changes, "
          f"{len(negative['masked_redirects_rejected_after_placement'])} redirects, "
          f"{len(negative['rejected_compiler_lengths'])} unequal compiler extents")
    return {'placed.bin': placed, 'records.json': record, 'target.tsv': ('\n'.join(rows)+'\n').encode(),
            'candidate.json': encode(candidate(previous, placed, record))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true', help='regenerate this packet only')
    args = parser.parse_args()
    print(HERE.name, 'node #115', NODE, 'base', BASE, flush=True)
    if not args.record:
        check(inputs() == load(HERE/'records.json')['inputs'], 'compiler or evidence inputs changed')
    for name, data in verify(build()).items():
        path = HERE / name
        if args.record:
            path.write_bytes(data)
        check(path.read_bytes() == data, 'different ' + name)
    print('PASS')


if __name__ == '__main__':
    main()
