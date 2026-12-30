"""Static comparison of the Stored send, its cold release and the overlapping moves."""
import argparse
import io
import json
from pathlib import Path
import runpy

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RSP
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
base = runpy.run_path(str(P.parent / 'check.py'))
Object, require, sha, compare, fields, displacement = (
    base[k] for k in ('Object', 'require', 'sha', 'compare', 'fields', 'displacement'))
SEND, DROP = 0x2cedf60, 0x2c9b1b0
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def copies(raw):
    # Record only register/stack move dependencies in the straight-line
    # rejection sequence. Entries are byte offsets in the rejected value.
    registers = {'cl': [0]}
    writes, origins = [], {}
    ins = list(md.disasm(raw, 330))
    require(len(ins) == 7 and sum(i.size for i in ins) == 33, 'copy bounds')
    for i in ins:
        require(i.mnemonic in ('mov', 'movaps', 'movups'), 'move')
        dst, src = i.operands
        store = dst.type == X86_OP_MEM
        mem, reg = (dst, src) if store else (src, dst)
        require(mem.type == X86_OP_MEM and reg.type == X86_OP_REG and
                mem.mem.base == X86_REG_RSP and not mem.mem.index, 'stack copy')
        name = i.reg_name(reg.reg)
        at, width = mem.mem.disp, reg.size
        if not store:
            require(width == 16 and 96 <= at <= 127, 'source range')
            registers[name] = list(range(at-95, at-95+width))
            continue
        require(name in registers and len(registers[name]) == width, 'register definition')
        writes.append([i.address, at, registers[name][0], width])
        for index, origin in enumerate(registers[name], at):
            require(index == origin, 'wrong source byte')
            origins.setdefault(index, []).append(origin)
    require(set(origins) == set(range(48)) and
            {k:v for k,v in origins.items() if len(v)>1} == {32:[32,32]}, 'coverage')
    return writes


def symbols(directory):
    for path in sorted(directory.glob('probe.probe.*.rcgu.o')):
        obj = Object(path)
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for name, sec, pos, size, kind in obj.symbols:
            if not sec or kind != 2 or not ('11send_status17h' in name or 'probe..Stored' in name):
                continue
            require(pos == 0 and size == len(obj.data[sec]), 'STT_FUNC bounds')
            yield name, obj, sec, elf


def unwind(im, frames, pc, elf, name):
    util = base['unwind']
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    compiled = util['object_unwind'](elf, sym)
    return util['check_unwind'](im.blob, ELFFile(io.BytesIO(im.blob)), frames[pc], compiled)


def bind(pc, src, native, refs, dests):
    require(len(src) == len(native), 'extent')
    for (off, kind, add, sym), (want, key, dest) in zip(refs, dests, strict=True):
        require((kind, add) == (want,-4) and key in sym[0], 'source symbol')
        op = src[off-1:off] if kind == 4 else src[off-2:off]
        require(op in ((b'\xe8',) if kind == 4 else (b'\xff\x15', b'\xff\x25')) and
                op == native[off-len(op):off] and displacement(pc,native,off) == dest, 'call target')
    rels = fields(refs)
    for r, (_, _, dest) in zip(rels, dests, strict=True):
        r['destination'] = dest
    score = compare(src,native,rels)
    if pc == SEND:
        require(not score['relocation_qualified'] and
                all(330 <= i < 363 for i in score['non_relocation_difference_offsets']), 'residual')
        require(src[286:289] == native[286:289] == b'\xff\x50\x08', 'wake')
        copies(native[330:363])
    else:
        require(score['relocation_qualified'], 'drop bytes')
    return dict(start=pc, end=pc+len(src), source=src.hex(), target=native.hex(),
                source_sha256=sha(src), target_sha256=sha(native), relocations=rels, comparison=score)


def measure(directory, im, frames, earlier):
    syms = list(symbols(directory))
    parents = [r for r in syms if '11send_status17h' in r[0]]
    require(len(parents) == 3, 'sender count')
    keep = []
    for old in earlier[:2]:
        _, obj, sec, _ = next(r for r in parents if sha(r[1].data[r[2]]) == old['source_sha256'])
        require(fields(obj.rela(sec)) == old['relocations'], 'other sender edges')
        keep.append(old['source_sha256'])
    name, obj, sec, elf = next(r for r in parents if len(r[1].data[r[2]]) == 422)
    refs = list(obj.rela(sec))
    drop_name = refs[1][3][0]
    require(refs[3][3][0] == drop_name and 'probe..Stored' in drop_name, 'shared release')
    (_, ob, section, other), = (r for r in syms if r[0] == drop_name)
    send_calls = [(4,'10find_block',0x2ccfc90), (4,'4drop',DROP), (9,'process5abort',0x64e02e8),
                  (4,'4drop',DROP), (4,'_Unwind_Resume',0x63f0a50), (9,'panic_in_cleanup',0x64df4c0)]
    free = (9,'_rjem_sdallocx',0x64df4a0)
    drop_calls = [(9,'9drop_slow',0x64e4cb8), free, (4,'messages..Parent',0x2c9cbf0),
                  free, free, (4,'_Unwind_Resume',0x63f0a50)]
    rows = []
    for pc, unit, key, table, func, expected in [
        (SEND,obj,sec,elf,name,send_calls), (DROP,ob,section,other,drop_name,drop_calls)
    ]:
        raw = unit.data[key]
        start,end = im.exact_fde(pc)
        native = im.read(start,end-start)
        rels = list(unit.rela(key))
        row = bind(pc, raw, native, rels, expected)
        row['unwind'] = unwind(im, frames, pc, table, func)
        for off in [0,len(native)-1] + [r[0] for r in rels]:
            bad = bytearray(native)
            bad[off] ^= 1
            try:
                bind(pc,raw,bytes(bad),rels,expected)
            except ValueError:
                continue
            raise AssertionError('accepted modified code')
        rows.append(row)
    require(rows[1]['source_sha256'] == earlier[2]['drop']['source_sha256'], 'release identity')
    helper = base['block'](im,SEND,obj,refs[0][3][0])
    require(helper['source'] == earlier[2]['block']['source'], 'same block search')
    src, target = (bytes.fromhex(rows[0][k])[330:363] for k in ('source','target'))
    for seq in (src,target):
        require(seq.count(b'\x7f') == 1, 'overlap displacement')
        try:
            copies(seq.replace(b'\x7f', b'\x7e'))
        except ValueError:
            continue
        raise AssertionError('accepted shifted source')
    return dict(rows=rows, target_writes=copies(target), source_writes=copies(src),
                block=helper, preserved_senders=keep)


def run(w):
    im = base['image']()
    frames = {r['start']:r for r in base['eh_frame_records'](im.blob,base['sections'](im.blob))[1]}
    earlier = json.loads((P.parent/'records.json').read_text(encoding="utf-8"))['records']
    slots = {0x64e4cb8:0x5a8e7c0, 0x64df4a0:0x635de30, 0x64e02e8:0x5c9b050, 0x64df4c0:0x1680cab}
    require(all(im.relative()[a] == b for a,b in slots.items()), 'GOT')
    base['unwind']['check_unwind_slots'](ELFFile(io.BytesIO(im.blob)),im.blob,im.relative())
    doc = measure(w/'first/stored2',im,frames,earlier)
    require(doc == measure(w/'second/stored2',im,frames,earlier), 'second build')
    (_, obj, sec, _), = (r for r in symbols(w/'first/stored3') if '11send_status' in r[0] and
                      any('probe..Stored' in s[0] for o,k,a,s in r[1].rela(r[2])))
    body = obj.data[sec]
    require(len(body) == 789, 'three-unit control')
    doc.update(target_sha256=base['SHA256'], slots=slots,
               three_units=dict(size=len(body), body=body.hex(), relocations=fields(obj.rela(sec))))
    return doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    data = run(args.work)
    path = P/'records.json'
    raw = json.dumps(data, indent=2)+'\n'
    if args.write:
        path.write_text(raw, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == raw, 'replay')
    print('Linux x86-64 #115',data['target_sha256'])
    for row in data['rows']:
        c = row['comparison']
        print(hex(row['start']),c['bytes'],'bytes,',c['raw_equal_bytes'],'raw,',
              c['equal_non_relocation_bytes'],'of',c['non_relocation_bytes'],'outside fields')
    print('Two builds, unchanged siblings, unwind, overlap and mutation checks passed.')
    print('Three-unit control 789 bytes. Sender remains unequal. No credit.')
