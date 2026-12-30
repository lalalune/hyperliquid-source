"""RE-009 #3910. Checkpoint path collection. Run from repository root."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'research/work-items/RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, frame, one, prior, require, sha, word
from visitor import data, function, read, rows, secs


WINDOW_PREFIX = 'node115-storage-checkpoint-paths-'
FDES = {r['start']: r['fde'] for r in rows}
COLLECT, FOLD, SRC, DST = 0x3d5dab0, 0x37c1330, 0x3d65110, 0x3d55c50
CALLER = 0x38c51f0
LENGTH = {COLLECT: 486, FOLD: 323, SRC: 123, DST: 120, CALLER: 1268}
PATTERN = {COLLECT: ('from_iter_in_place',), FOLD: ('map..Map', '8try_fold17h'),
           SRC: ('IntoIter', '4drop17h'), DST: ('InPlaceDstDataSrcBufDrop',)}


def target_fde(start):
    addr = FDES[start]
    f = read(addr, 4+word(read(addr, 4), 0))
    require(addr+8+word(f, 8) == start and word(f, 12) == LENGTH[start], 'target FDE')
    t = secs['.text']
    require(t['address'] <= start and start+LENGTH[start] <= t['address']+t['size'], 'text')
    return f


def incoming(dyn, wins):
    out = []
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    start = CALLER
    target_fde(start)
    ins = {i.address: i for i in cs.disasm(read(start, LENGTH[start]), start)}
    require(sum(i.size for i in ins.values()) == LENGTH[start], 'caller decode')
    for pc, dest in ((0x38c5217, 0x4468e30), (0x38c529f, COLLECT),
                     (0x38c55f9, 0x436cb90), (0x38c550d, 0x1561530)):
        i = ins[pc]
        require(i.mnemonic == 'call' and i.size == 5 and i.bytes[0] == 232 and
                pc+5+word(i.bytes, 1) == dest, 'incoming')
        out.append(dict(start=start, pc=pc, raw=i.bytes.hex(), destination=dest))
        print(hex(pc), '->', hex(dest))
    for pc, slot, dest in ((0x38c565a, 0x64e9268, 0x36f2690), (0x38c5498, 0x64e0928, 0x1500a60)):
        i = ins[pc]
        require(bytes(i.bytes[:-4]) == (b'\xff\x15' if pc == 0x38c565a else b'\x4c\x8b\x35')
                and pc+i.size+word(i.bytes, i.size-4) == slot
                and dyn[slot] == ('relative', dest), 'caller GOT')
        out.append(dict(start=start, pc=pc, raw=i.bytes.hex(), slot=slot, destination=dest))
        print(hex(pc), 'via', hex(slot), '->', hex(dest))
    require(ins[0x38c54e6].mnemonic == 'call' and ins[0x38c54e6].op_str == 'r14', 'directory call')
    for ref in out:
        a = ref['destination']
        if a == COLLECT:
            continue
        w = wins[a]
        require(sha(read(a, w['end']-a)) == w['target_body_sha256'], 'caller peer')
        ref.update(peer=w['id'], peer_sha256=w['target_body_sha256'])
    return out


def find(folder, start):
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC':
                    continue
                if not all(token in s.name for token in PATTERN[start]):
                    continue
                sec = obj.get_section(s['st_shndx'])
                require(s['st_value'] == 0 and s['st_size'] == sec.data_size
                        and sec.name == '.text.'+s.name, 'STT_FUNC')
                yield s.name, obj.get_section_by_name('.eh_frame').data()


def unwind(start, eh, src, lsda, dyn):
    pos, native = FDES[start], target_fde(start)
    obj_pos = eh.index(src)
    oc = frame(eh, obj_pos+4-word(src, 4))
    c = pos+4-word(native, 4)
    tc = read(c, 4+word(read(c, 4), 0))
    record = dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                  cie=hex(c), source_cie=oc.hex(), target_cie=tc.hex())
    require(src[12:17] == native[12:17] and src[16] == (4 if start == COLLECT else 0), 'augmentation')
    skip = 17+src[16]
    pad = 4 if start == SRC else 0
    require(src[skip:] == native[skip:]+bytes(pad), 'CFI and DW_CFA_nop')
    if start == COLLECT:
        require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0'
                and tc[18] == 0x9b, 'personality CIE')
        slot = c+19+word(tc, 19)
        require(dyn[slot] == ('relative', 0x5cad7b0), 'personality')
        addr = pos+17+word(native, 17)
        require(lsda and read(addr, len(lsda)) == lsda != read(addr+1, len(lsda)), 'LSDA')
        record.update(personality_slot=hex(slot), lsda=hex(addr), lsda_hex=lsda.hex())
    else:
        require(not lsda and tc == oc and tc[9:12] == b'zR\0', 'plain CIE')
    return record


def check(folder, start, names, dyn, stub, offset):
    sym, eh = names[start]
    raw, refs, src, lsda = function(folder, sym)
    size = LENGTH[start]
    require(len(raw) == size and len(refs) == (11 if start == COLLECT else 2), 'extent and fields')
    record = unwind(start, eh, src, lsda, dyn)
    dests = {names[a][0]: (4, a) for a in (FOLD, SRC, DST)}
    dests.update({'_rjem_sdallocx': (9, 0x64df4a0), '_rjem_realloc': (9, 0x64df588),
                  '_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error': (9, 0x64df490),
                  '_Unwind_Resume': (4, stub)})
    fields, mask, placed = [], set(), bytearray(raw)
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = list(cs.disasm(raw, 0))
    require(sum(i.size for i in ins) == len(raw), 'complete decode')
    operands = {i.address+i.size-4: i for i in ins if i.size >= 5}
    for off, (label, kind, add) in sorted(refs.items()):
        k, dest = dests[label]
        require(kind == k and add == -4 and 0 <= off <= size-4 and raw[off:off+4] == bytes(4),
                'RELA field')
        i = operands[off]
        if kind == 9:
            require(i.disp_size == 4 and i.disp_offset + i.address == off and
                    i.mnemonic in ('mov', 'call', 'jmp') and
                    any(x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP for x in i.operands),
                    'GOT operand')
        else:
            require(i.size == 5 and i.bytes[0] == 232, 'direct call')
        mask.update(range(off, off+4))
        fields.append(dict(offset=off, symbol=label, kind=kind, addend=add, destination=hex(dest)))
        struct.pack_into('<i', placed, off, dest+add-start-off)
    t = read(start, size)
    require(len(mask) == 4*len(refs) and placed == t, 'placed mismatch')
    require(placed != read(start+1, size) and placed[:-1] != t, 'boundaries')
    for i in range(size):
        bad = placed.copy()
        bad[i] ^= 1
        require(bad != t, 'byte mutation')
    for off in refs:
        bad = placed.copy()
        struct.pack_into('<i', bad, off, word(bad, off)+1)
        require(bad != t, 'destination shift')
    equal = sum(x == y for x, y in zip(raw, t))
    print(hex(start), 'size', size, 'raw', equal, 'unmasked', size-len(mask),
          'placed', len(placed), 'LSDA', len(lsda), 'FDE', hex(FDES[start]))
    print('RELA', ' '.join(f"{r['offset']:x}/{r['kind']}/{r['destination']}" for r in fields))
    record.update(start=start, end=start+size, symbol=sym, source_offset=offset,
                  target_sha256=sha(t), source_body_sha256=sha(placed), unplaced=raw.hex(),
                  raw_equal=equal, fields=fields)
    return record, placed


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)

    dyn, stub = addresses(data, secs)
    registry = [w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115']
    wins = {w['start']: w for w in registry}
    for slot, child, tag in [(0x64df4a0, 0x635de30, '_rjem_sdallocx'),
                             (0x64df588, 0x635a7a0, '_rjem_realloc'),
                             (0x64df490, 0x141e251, 'handle_alloc_error')]:
        w = wins[child]
        require(dyn[slot] == ('relative', child) and tag in w['label'] and
                sha(read(child, w['end']-child)) == w['target_body_sha256'], 'allocator child')
        print(hex(slot), '->', hex(child), tag)
    neg = args.build/'c4'
    control, _, control_frame, control_lsda = function(neg, one(find(neg, COLLECT))[0])
    require(len(control) == 478 and len(control_lsda) == 44, 'CGU4 control')
    print('four-unit collector', len(control), 'vs 486, LSDA', len(control_lsda), 'vs 28')
    doc = dict(target_sha256=SHA, control_body=control.hex(), control_fde=control_frame.hex(),
               control_lsda=control_lsda.hex(), calls=incoming(dyn, wins), records=[], rechecked=[])
    folder = args.build/'c3'
    names = {a: one(find(folder, a)) for a in PATTERN}
    blob = b''
    for start in names:
        r, b = check(folder, start, names, dyn, stub, len(blob))
        if start in (SRC, DST):
            w = wins[start]
            require(w['end'] == r['end'] and w['target_body_sha256'] == sha(b), 'old drop')
            del r['source_offset']
            doc['rechecked'].append(dict(r, registered=w['id']))
            continue
        for w in registry:
            if w['target'] == 'node115' and start < w['end'] and w['start'] < r['end']:
                require(w['id'] == WINDOW_PREFIX+format(start, 'x'), 'overlap '+w['id'])
        doc['records'].append(r)
        blob += b
    for name, result in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(result)
        require((HERE/name).read_bytes() == result, name)
    print('PASS 1052 byte flips, 17 destination shifts, truncations, entry shifts', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r["start"], r["end"]
        label, dep = {COLLECT: ("Checkpoint paths from_iter_in_place", "rust-alloc"),
                      FOLD: ("Checkpoint paths Map::try_fold over Skip", "rust-core")}[start]
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 sysroot with checkpoint paths and placed RELA fields",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CFI and LSDA",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 2, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
