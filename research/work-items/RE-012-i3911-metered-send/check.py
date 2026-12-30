"""Whole-function comparisons for the three niche-bearing metered sends."""
import argparse
from bisect import bisect_right
import io
import json
from pathlib import Path
import runpy
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
sys.path.insert(0, str(P.parent / "RE-012-node115-pool-constructor"))
from proof import (Object, SHA256, compare, displacement, eh_frame_records, image,
                   require, sections, sha, stable)

unwind = runpy.run_path(str(P.parent / "RE-001-node115-residual-collection-drops/check.py"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
TASK, VIEW, STORED = 0x2ceda40, 0x2cedc50, 0x2cedf60
# Width, find_block, payload drop, native end, selected and control sizes.
cases = {
    TASK: (64, 0x2cd0010, 0x2c995f0, 0x2cedc4d, 525, 461),
    VIEW: (176, 0x2cd0390, 0x2ca03a0, 0x2ceddf8, 424, 392),
    STORED: (48, 0x2ccfc90, 0x2c9b1b0, 0x2cee106, 523, 493),
}
copy, abort, resume, panic = 0x64df508, 0x64e02e8, 0x63f0a50, 0x64df4c0
got = {abort: ('process5abort', 0x5c9b050), panic: ('panic_in_cleanup', 0x1680cab),
       0x64df480: ('_rjem_malloc', 0x6355830), 0x64df490: ('handle_alloc_error', 0x141e251),
       0x64df520: ('panic_const_add_overflow', 0x1681da0)}
names = {TASK: 'Task', VIEW: 'PeerView', STORED: 'Stored'}


def incoming(im, frames):
    starts = sorted(frames)
    out = []
    for pc, site, dest, file, line, col in [
        (0x2af93b6, 0x6448250, TASK, 'server', 613, 50),
        (0x2af76e6, 0x64481a8, VIEW, 'execution_state', 154, 21),
        (0x2e0dbfa, 0x6451c18, STORED, 'mempool', 358, 32),
        (0x2e1b3dd, 0x6451c00, STORED, 'mempool', 338, 32),
        (0x2e1e913, 0x6451be8, STORED, 'mempool', 809, 14),
    ]:
        start = starts[bisect_right(starts, pc)-1]
        end = frames[start]['end']
        require(pc+5 <= end, 'caller end')
        ins = list(md.disasm(im.read(start, pc+5-start), start))
        call = ins[-1]
        require(call.address == pc and call.mnemonic == 'call' and call.op_str == hex(dest), 'xref')
        loc, = [i for i in ins[-4:-1] if i.bytes[:3] == b'\x48\x8d\x15'
                and displacement(i.address, i.bytes, 3) == site]
        coord = im.location(site, im.relative())
        require(coord == ('node/src/consensus/'+file+'.rs', line, col), 'caller location')
        out.append(dict(start=start, end=end, lea=loc.address, location=site, source=coord,
                        call=pc, dest=dest, raw=im.read(loc.address, pc+5-loc.address).hex()))
    return out


def funcs(directory):
    result = {}
    for path in sorted(directory.glob('probe.probe.*.rcgu.o')):
        obj = Object(path)
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        syms = elf.get_section_by_name('.symtab')
        for name, sec, pos, size, kind in obj.symbols:
            if kind != 2 or not sec or '11send_status17h' not in name:
                continue
            body = obj.data[sec]
            refs = list(obj.rela(sec))
            pc, = [k for k, typ in names.items() if any('messages..'+typ+'$GT$' in r[3][0] for r in refs)]
            require(pc not in result and not pos and size == len(body), 'unique full sender')
            sym, = syms.get_symbol_by_name(name)
            result[pc] = (obj, body, refs, unwind['object_unwind'](elf, sym))
    require(result.keys() == cases.keys(), 'senders')
    return result


def fields(refs):
    return [dict(offset=o, kind=k, addend=a, symbol=stable(s[0])) for o,k,a,s in refs]


def body_for(obj, name):
    sec, = [s for n,s,v,z,k in obj.symbols if s and n == name and k == 2
            and v == 0 and z == len(obj.data[s])]
    return obj.data[sec], list(obj.rela(sec))


def block(im, pc, obj, sym):
    width, addr = cases[pc][:2]
    body, refs = body_for(obj, sym)
    require('10find_block' in sym and im.exact_fde(addr) == (addr, addr+len(body)), 'block FDE')
    native = im.read(addr, len(body))
    rels = fields(refs)
    score = compare(body, native, rels)
    require(score['relocation_qualified'] and len(body) == 434, 'block bytes')
    for rel, dest in zip(rels, (0x64df480, 0x64df490, 0x644ee98, 0x64df520), strict=True):
        require(displacement(addr, native, rel['offset']) == dest and rel['addend'] == -4, 'block edge')
        if dest in got:
            require(rel['kind'] == 9 and got[dest][0] in rel['symbol'], 'block GOT')
        else:
            path, line, col = im.location(dest, im.relative())
            require(rel['kind'] == 2 and path.endswith('/tokio/src/sync/mpsc/block.rs')
                    and (line, col) == (361, 36), 'overflow')
        rel['destination'] = dest
    require(any(i.mnemonic == 'mov' and i.op_str == f'edi, {32*(1+width):#x}'
                for i in md.disasm(body, 0)), 'allocation')
    return dict(start=addr, source=body.hex(), target=native.hex(), relocations=rels, comparison=score)


def calls(body):
    decoded = list(md.disasm(body, 0))
    require(sum(i.size for i in decoded) == len(body), 'decode')
    return [i for i in decoded if i.mnemonic == 'call']


def edges(pc, native, src, refs):
    _, find, drop = cases[pc][:3]
    want = ([copy, copy, find, copy, None, copy, copy] if pc == VIEW else [find, None])
    want += [drop, abort, drop, resume, panic]
    src_calls = calls(src)
    raw = []
    for j, (call, dest) in enumerate(zip(calls(native), want, strict=True)):
        if dest is None:
            require(call.bytes == src_calls[j].bytes == b'\xff\x50\x08', 'wake')
            raw.append(dict(offset=call.address, dynamic_slot=8))
            continue
        off = call.address + call.size - 4
        indirect = dest in got or dest == copy
        require(call.bytes[:-4] == (b'\xff\x15' if indirect else b'\xe8') and
                displacement(pc, native, off) == dest, 'native edge')
        item = dict(offset=off, destination=dest)
        if pc != STORED or j == 0:
            s = src_calls[j]
            r, = [r for r in refs if r['offset'] == s.address+s.size-4]
            key = {copy:'memcpy', find:'10find_block', drop:'messages..'+names[pc]+'$GT$',
                   resume:'_Unwind_Resume', abort:'process5abort', panic:'panic_in_cleanup'}[dest]
            require(s.bytes[:-4] == call.bytes[:-4] and key in r['symbol']
                    and r['kind'] == (9 if indirect else 4) and r['addend'] == -4, 'compiler edge')
            require(r['offset'] == off + (5 if pc == VIEW and off == 350 else 0), 'call position')
            item['source_offset'] = r['offset']
        raw.append(item)
    if pc != STORED:
        require(len(src_calls) == len(want) == len(refs)+1, 'call coverage')
    return raw


def residual(pc, native, src, rels):
    # A displaced memcpy field has no common mask at either offset.
    fixed = [r for r in rels if pc != VIEW or r['offset'] != 355]
    result = compare(src, native, fixed)
    lo, hi = (410,466) if pc == TASK else (330,359)
    require(not result['relocation_qualified'] and
            all(lo <= i < hi for i in result['non_relocation_difference_offsets']), 'unexpected delta')
    order = []
    for data in (native, src):
        chunk = data[lo:hi]
        instructions = list(md.disasm(chunk,lo))
        require(sum(i.size for i in instructions) == len(chunk), 'partial instruction')
        order.append([(i.mnemonic, i.op_str if i.mnemonic != 'call' else 'memcpy')
                      for i in instructions])
    a,b = order
    require(sorted(a) == sorted(b) and a != b, 'rejection instruction set')
    if pc == TASK:
        require(a == [b[i] for i in (7,8,1,2,3,6,5,4,0)], 'task order')
    else:
        require(a == b[1:] + b[:1], 'view order')
    return dict(comparison=result, common_fields=[r['offset'] for r in fixed],
                start=lo, end=hi, target_order=a, source_order=b)


def run(folder):
    im = image()
    elf = ELFFile(io.BytesIO(im.blob))
    frames = {r['start']:r for r in eh_frame_records(im.blob, sections(im.blob))[1]}
    require(im.imports[copy] == 'memcpy', 'copy import')
    for slot, (_, target) in got.items():
        require(im.relative()[slot] == target, 'relative binding')
    unwind['check_unwind_slots'](elf, im.blob, im.relative())
    output = dict(target_sha256=SHA256, callers=incoming(im, frames), records=[])
    first, second, control = [funcs(folder / sub) for sub in ('first/2','second/2','first/3')]
    for pc,(width,find,drop,end,size,old_size) in cases.items():
        obj,src,rr,uw = first[pc]
        rels = fields(rr)
        _,old,old_refs,old_uw = control[pc]
        require(len(src) == size and len(old) == old_size, 'variant size')
        require(im.exact_fde(pc) == (pc,end), 'sender extent')
        native = im.read(pc,end-pc)
        bound = edges(pc,native,src,rels)
        mask = (32*width+16).to_bytes(4, 'little')
        require(native.count(mask) == src.count(mask) == 1, 'ready bitmap')
        require(native.count(b'\x83\xe3\x1f') == src.count(b'\x83\xe3\x1f') == 1, 'ticket mask')
        require(len({(ticket & 31)*width for ticket in range(32)}) == 32 and
                ((32 & 31)*width, (63 & 31)*width) == (0,31*width), 'block boundary')
        def child(unit):
            ob,body,refs,info = unit
            sym, = [s[0] for o,k,a,s in refs if '10find_block' in s[0]]
            return block(im,pc,ob,sym)
        helper = child(first[pc])
        _, rebuilt, refs, uw2 = second[pc]
        require((src,rels,uw,helper) == (rebuilt,fields(refs),uw2,child(second[pc])), 'repeat')
        drop_name, = set(s[0] for o,k,a,s in rr if 'messages..'+names[pc]+'$GT$' in s[0])
        cleanup, cleanup_refs = body_for(obj,drop_name)
        begin,stop = im.exact_fde(drop)
        target_drop = im.read(begin,stop-begin)
        det = dict(start=begin, end=stop, source_size=len(cleanup), source_sha256=sha(cleanup),
                   target_sha256=sha(target_drop), relocations=fields(cleanup_refs))
        if len(cleanup) == len(target_drop):
            det['comparison'] = compare(cleanup,target_drop,det['relocations'])
            require(det['comparison']['relocation_qualified'], 'stored drop')
        rec = dict(start=pc, end=end, width=width, name=names[pc], fde=frames[pc],
                   source=src.hex(), target=native.hex(), source_sha256=sha(src),
                   target_sha256=sha(native), relocations=rels, calls=bound, block=helper,
                   drop=det, control=dict(size=len(old), source=old.hex(), sha256=sha(old),
                                          relocations=fields(old_refs), unwind=old_uw))
        if pc != STORED:
            rec['unwind'] = unwind['check_unwind'](im.blob,elf,frames[pc],uw)
            rec['delta'] = residual(pc,native,src,rels)
            for off in (0, rels[-1]['offset']-1):
                bad = bytearray(native)
                bad[off] ^= 1
                try:
                    residual(pc, bytes(bad), src, rels)
                except ValueError:
                    continue
                raise AssertionError('accepted boundary mutation')
            score = rec['delta']['comparison']
            print(f"{pc:#x} {len(src)}/{len(native)} raw {score['raw_equal_bytes']}, "
                  f"{len(score['non_relocation_difference_offsets'])} differences outside common fields, "
                  f"LSDA {len(bytes.fromhex(uw['lsda_hex']))} equal")
        else:
            rec['source_unwind'] = uw
            print(f"{pc:#x} {size}/{len(native)} extent mismatch, inline rejection cleanup")
        print(f"  {find:#x} find_block 418/418 outside four fields, drop {drop:#x} "
              f"{len(cleanup)}/{len(target_drop)}")
        for offset in [e['offset'] for e in bound]:
            bad = bytearray(native)
            bad[offset] ^= 1
            try:
                edges(pc,bytes(bad),src,rels)
            except ValueError:
                continue
            raise AssertionError('accepted bad edge')
        output['records'].append(rec)
    return output


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('folder',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    print('Linux x86-64 #115',SHA256)
    report = json.dumps(run(args.folder), indent=2)+'\n'
    path = P/'records.json'
    if args.write:
        path.write_text(report, encoding="utf-8")
    require(report == path.read_text(encoding="utf-8"), 'raw replay')
    print('Five incoming sites, two builds, MemorySSA control and call corruption checks passed.')
    print('No sender qualifies. No helper credit or gate change.')
