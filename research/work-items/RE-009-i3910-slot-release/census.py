"""RE-009 #3910. Slot iterator and shared error cleanup. Run from repository root."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'research/work-items/RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, frame, one, prior, require, sha, word
from visitor import data, function, read, rows, secs

WINDOW_PREFIX = 'node115-storage-slot-release-'
FDES = {r['start']: r['fde'] for r in rows}
ITER, ERROR = 0x3d56240, 0x3d57b50
LENGTH = {ITER: 288, ERROR: 48, 0x3d4c440: 601, 0x3d4a1f0: 1097, 0x3c27d10: 530}


def target_fde(start):
    addr = FDES[start]
    f = read(addr, 4+word(read(addr, 4), 0))
    require(addr+8+word(f, 8) == start and word(f, 12) == LENGTH[start], 'target FDE')
    t = secs['.text']
    require(t['address'] <= start and start+LENGTH[start] <= t['address']+t['size'], 'text')
    return f


def incoming():
    out = []
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, calls in [(0x3c27d10, {0x3c27ee9: 0x3d4c440}),
                         (0x3d4c440, {0x3d4c5f3: ITER, 0x3d4c67d: ITER}),
                         (0x3d4a1f0, {0x3d4a5b6: ERROR})]:
        target_fde(start)
        code = read(start, LENGTH[start])
        ins = {i.address: i for i in cs.disasm(code, start)}
        for pc, dest in calls.items():
            i = ins[pc]
            require(i.mnemonic == 'call' and i.size == 5 and i.bytes[0] == 232 and
                    pc+5+word(i.bytes, 1) == dest, 'incoming')
            out.append(dict(start=start, pc=pc, raw=i.bytes.hex(), destination=dest))
            print(hex(pc), '->', hex(dest))
    return out


def find(folder, start):
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC':
                    continue
                if start == ITER:
                    if 'IntoIter' not in s.name or '4drop17h' not in s.name:
                        continue
                elif 'rowerror13release_error17h' not in s.name:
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
    require(src[12:17] == native[12:17] and src[16] == (4 if start == ITER else 0), 'augmentation')
    skip = 17+src[16]
    require(src[skip:] == native[skip:]+bytes(4), 'CFI with four trailing DW_CFA_nop')
    if start == ITER:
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
    require(len(raw) == size and len(refs) == (6 if start == ITER else 1), 'size and field count')
    record = unwind(start, eh, src, lsda, dyn)
    dests = {'sdallocx': (9, 0x64df4a0), '_Unwind_Resume': (4, stub), names[ERROR][0]: (4, ERROR)}
    fields, mask, placed = [], set(), bytearray(raw)
    for off, (label, kind, add) in sorted(refs.items()):
        k, dest = (9, 0x64df4c0) if label.endswith('16panic_in_cleanup') else dests[label]
        require(kind == k and add == -4 and 0 <= off <= size-4 and raw[off:off+4] == bytes(4),
                'RELA field')
        require(kind == 9 or raw[off-1] == 232, 'direct call')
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
    require(sha((args.build/'allocator.rs').read_bytes()) ==
            '42d7d96cf1d5ebbc747b37ff7c507a649a73abf6274a961bf118a896fcb7f38a', 'allocator')
    dyn, stub = addresses(data, secs)
    require(dyn[0x64df4a0] == ('relative', 0x635de30) and
            dyn[0x64df4c0] == ('relative', 0x1680cab) and stub == 0x63f0a50, 'runtime')
    neg = args.build/'local'
    control = function(neg, one(find(neg, ITER))[0])[0]
    require(len(control) == 256, 'local drop control')
    print('local drop', len(control), 'vs 288')
    doc = dict(target_sha256=SHA, local_drop=control.hex(), calls=incoming(), records=[])
    folder = args.build/'split'
    names = {a: one(find(folder, a)) for a in [ITER, ERROR]}
    registry = prior.load_registry(ROOT)['windows']
    blob = b''
    for start in names:
        r, b = check(folder, start, names, dyn, stub, len(blob))
        for w in registry:
            if w['target'] == 'node115' and start < w['end'] and w['start'] < r['end']:
                require(w['id'] == WINDOW_PREFIX+format(start, 'x'), 'overlap '+w['id'])
        doc['records'].append(r)
        blob += b
    for name, result in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(result)
        require((HERE/name).read_bytes() == result, name)
    print('PASS 336 byte flips, 7 destination shifts, truncations, entry shifts', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r["start"], r["end"]
        label, dep = {ITER: ("Slot scan IntoIter Drop::drop", "rust-alloc"),
                      ERROR: ("Slot scan error drop glue", "rust-core")}[start]
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 sysroot with slot row types and placed RELA fields",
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
