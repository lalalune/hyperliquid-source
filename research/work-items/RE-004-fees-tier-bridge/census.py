"""RE-004 #3913. Compare the nested list cleanup on the fee selector path."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-stake-discount-json-pretty')]
import fees_credit_distribution_115 as target
import verify as elf
import capstone as cs

WINDOW_PREFIX = 'node115-fees-tier-bridge-'
DROP = 0x567a600
FOLDER = 0x5b12d90
NODE = 0x562afb0
GROW = 0x5962540
BRIDGE = 0x5b359e0
SLOT = 0x64df4a0
UNITS = {
    DROP: (257, 'linked_list..LinkedList$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h'),
    FOLDER: (131, 'drop_in_place$LT$rayon..iter..extend..ListVecFolder'),
    NODE: (131, 'drop_in_place$LT$alloc..collections..linked_list..Node'),
    GROW: (100, '8grow_one17h'),
    BRIDGE: (1430, 'bridge_producer_consumer6helper'),
}


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path+'/bodies.bin', path+'/census.json'
    r, = records
    assert r['start'] == DROP and r['end'] == DROP+257
    w = dict(id=WINDOW_PREFIX+'567a600', target='node115', component='fees',
             dependency='rust-alloc', start=DROP, end=DROP+257,
             label='LinkedList drop for parallel fee tier changes',
             target_body_sha256=r['target_body_sha256'],
             source_kind='Rust 1.95.0 alloc via Rayon 1.10.0',
             boundary_basis='Complete .text FDE and LinkedList::drop STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=257, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    return dict(windows=[w], evidence_sha256={data:bodies_sha, evidence:census_sha})


def extract(trial, variant):
    found = {}
    for path in sorted((ROOT/'work/fees-tier-bridge'/trial/variant).glob('bridge*.o')):
        secs, data, names, syms = elf.parse(path.read_bytes())
        for sym, kind, idx, value, size in syms:
            if kind != 2 or not size:
                continue
            for va, (_, pattern) in UNITS.items():
                if pattern not in sym or (variant == 'single' and va != BRIDGE):
                    continue
                body = data[idx]
                assert value == 0 and len(body) == size
                rels = []
                for off, info, add in struct.iter_unpack('<QQq', data[names['.rela'+secs[idx]['name']]]):
                    name, _, section, _, _ = syms[info >> 32]
                    rels.append(dict(offset=off, kind=info & 0xffffffff, addend=add,
                                     symbol=(name or secs[section]['name']).split('.llvm.')[0]))
                eh = data[names['.eh_frame']]
                frames = []
                for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']]):
                    if syms[info >> 32][2] == idx and add == value:
                        assert info & 0xffffffff == 2
                        length, ptr = struct.unpack_from('<II', eh, off-8)
                        cie = off-4-ptr
                        frames.append((eh[off-8:off-4+length], eh[cie:cie+24]))
                frame, = frames
                row = (sym.split('.llvm.')[0], body, rels, frame)
                # A private copy of the ListVecFolder glue occurs in two CGUs.
                if va in found:
                    assert va == FOLDER and found[va][:3] == row[:3], (va, sym, found[va][0])
                found[va] = row
    assert found.keys() == ({BRIDGE} if variant == 'single' else UNITS.keys())
    return found


def check(img, fs, tools, va, row):
    sym, body, rels, (obj, cie) = row
    size = UNITS[DROP if va == 0x2e4ba50 else va][0]
    frame = fs.range_of(va)
    assert frame['start'] == va and frame['end'] == va+size and len(body) == size
    fields = elf.fields_of(rels)
    want = {DROP: [SLOT], FOLDER: [SLOT, SLOT], NODE: [SLOT, SLOT],
            GROW: [0x5963650, 0x64df498], 0x2e4ba50: [SLOT]}[va]
    starts = {0x5963650, 0x141e264, 0x635de30}
    for start in starts:
        assert fs.range_of(start)['start'] == start
    dst, result, bound = elf.check_window(tools, starts, dict(start=va, length=size), body, fields)
    placed = bytearray(body)
    for addr, f, r in zip(want, bound, rels, strict=True):
        off = f['offset']
        assert f['symbol_va'] == addr and f['addend'] == -4 and body[off:off+4] == bytes(4)
        f['symbol'] = r['symbol']
        struct.pack_into('<i', placed, off, addr-va-off-4)
    assert placed == dst
    fde = frame['fde']
    linked = img.read(fde, len(obj))
    assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
    assert len(cie) == 24 and cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
    print(hex(va), result['raw_equal_bytes'], '/', size, 'raw, bound', [hex(i) for i in want],
          'CIE and CFI agree, low-bit changes rejected', size)
    return dict(start=va, end=va+size, frame=frame, symbol=sym, target_hex=dst.hex(),
                source_hex=body.hex(), source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(dst),
                relocations=bound, result=result, object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex())


def calls(img, fs, va):
    frame = fs.range_of(va)
    assert frame['start'] == va
    data = img.read(va, frame['end']-va)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ins = list(md.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    edges = {}
    for i in ins:
        if i.mnemonic == 'call' and (i.bytes[0] == 0xe8 or i.bytes[:2] == b'\xff\x15'):
            edges[i.address] = i.address+i.size+struct.unpack('<i', i.bytes[-4:])[0]
    return edges


def shape(bridge):
    """Resolve E8 and RIP operands for comparing two target copies only."""
    code = bytes.fromhex(bridge['target_hex'])
    start = bridge['frame']['start']
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, start))
    assert len(ins) == 314 and sum(i.size for i in ins) == len(code)
    fields = {}
    common = bytearray(code)
    for i in ins:
        if i.bytes[0] == 0xe8 and i.mnemonic == 'call':
            offset, size = i.imm_offset, i.imm_size
        elif any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            offset, size = i.disp_offset, i.disp_size
        else:
            continue
        assert size == 4
        idx = i.address-start+offset
        fields[i.address-start] = i.address+i.size+struct.unpack_from('<i', code, idx)[0]
        common[idx:idx+4] = bytes(4)
    assert len(fields) == 21
    bridge['references_by_instruction_offset'] = fields
    return common, fields


def main():
    assert __debug__
    image = (ROOT/target.BINARY).read_bytes()
    print('Linux x86-64 node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = elf.image_tools(image)
    elf.GOT = {'_rjem_je_sdallocx': 0x635de30, 'handle_error': 0x141e264}
    elf.CALLS = {'finish_grow': 0x5963650}
    variants = {k: extract('a', k) for k in ('split', 'short', 'single')}
    for k, rows in variants.items():
        assert rows == extract('b', k)
    print('Two builds agree for split, short and single')
    split = variants['split']
    records = [check(img, fs, tools, va, split[va]) for va in (DROP, FOLDER, NODE, GROW)]
    main_drop = records[0]
    main_drop['source_offset'] = 0
    twin = check(img, fs, tools, 0x2e4ba50, split[DROP])
    short = variants['short']
    assert short[GROW][1] == split[GROW][1]
    assert len(short[DROP][1]) == 257 and short[DROP][1] != split[DROP][1]
    diff = [i for i,(x,y) in enumerate(zip(short[DROP][1], split[DROP][1])) if x != y]
    assert diff == list(range(182,196))
    print('144-byte change control, same length, differences', diff)
    print('Node and folder lengths', len(short[NODE][1]), len(short[FOLDER][1]))
    assert len(short[NODE][1]) == len(short[FOLDER][1]) == 132
    callers = target.callers(img, fs, DROP)
    sites = {}
    for caller in callers:
        sites[hex(caller)] = [hex(a) for a,b in calls(img,fs,caller).items() if b == DROP]
        assert sites[hex(caller)]
    print('LinkedList drop direct callers', len(sites))
    bridges = []
    for va, parent, sel, worker in [(BRIDGE, 0x5b33d50, 0x54c2af0, 0x59ef310),
                                    (0x5b3cdf0, 0x5b33240, 0x54c4510, 0x59eec50)]:
        assert va in calls(img, fs, parent).values()
        frame = fs.range_of(va)
        assert frame['end'] == va+1430
        edges = calls(img, fs, va)
        for offset, dest in [(0x163,sel), (0x1bc,0x64e4d10), (0x1f1,SLOT),
                             (0x3e4,worker), (0x55e,FOLDER), (0x573,NODE), (0x57d,DROP)]:
            assert edges[va+offset] == dest
        assert tools[2][0x64e4d10] == (8,0,GROW)
        xrefs = target.callers(img, fs, va)
        assert len(xrefs) == 5 and set(xrefs) <= set(callers)
        for p in xrefs:
            assert va in calls(img, fs, p).values()
        print(hex(va), 'selector', hex(sel), 'worker', hex(worker), 'callers', list(map(hex, xrefs)))
        bridges.append(dict(frame=frame, callers=xrefs, edges=edges, target_hex=img.read(va,1430).hex()))
    (a, left), (b, right) = map(shape, bridges)
    assert a == b and left.keys() == right.keys()
    assert [off for off in left if left[off] != right[off]] == [0x163, 0x3e4]
    print('314 instructions per bridge, 21 PC-relative operands, distinct destinations at +0x163 and +0x3e4')
    negatives = []
    for key in ('single','split'):
        sym, raw, rels, _ = variants[key][BRIDGE]
        assert len(raw) != 1430
        print(key, 'bridge extent mismatch', len(raw), 'vs 1430')
        negatives.append(dict(variant=key, symbol=sym, source_hex=raw.hex(), relocations=rels))
    doc = dict(target_sha256=target.SHA256, source_sha256=elf.sha((HERE/'bridge.rs').read_bytes()),
               records=records[:1], support=records[1:], uncredited_twin=twin, callers=sites, bridges=bridges,
               short_drop_hex=short[DROP][1].hex(), negative_bridges=negatives)
    for name, data in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()), ('bodies.bin',split[DROP][1])]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
