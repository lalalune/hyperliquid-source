"""RE-009 #3910. Check slot vector teardown and the exceptional row release separately."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, frame, one, prior, require, sha, word
from visitor import data, function, read, rows, secs

WINDOW_PREFIX = 'node115-storage-slot-vector-release-'
OUTER, VECTOR, ROW = 0x3d55e60, 0x3da4c20, 0x3d87230
SIZE = {0x3d4a1f0: 1097, OUTER: 94, VECTOR: 164, ROW: 56}
md = Cs(CS_ARCH_X86, CS_MODE_64)
dyn, resume = addresses(data, secs)
frames = {f['start']: f['fde'] for f in rows}


def target(start):
    pos = frames[start]
    fde = read(pos, 4+word(read(pos, 4), 0))
    n = SIZE[start]
    text = secs['.text']
    require(text['address'] <= start and start+n <= text['address']+text['size'], 'section')
    require(pos+8+word(fde, 8) == start and word(fde, 12) == n, 'FDE')
    return fde, read(start, n)


def trace():
    links = []
    for start, pcs, child in [(0x3d4a1f0, (0x3d4a5dd, 0x3d4a603), OUTER),
                              (OUTER, (0x3d55e67,), VECTOR),
                              (VECTOR, (0x3da4cac,), ROW)]:
        _, body = target(start)
        ins = {i.address: i for i in md.disasm(body, start)}
        require(sum(i.size for i in ins.values()) == len(body), 'decode')
        for pc in pcs:
            call = ins[pc]
            require(call.bytes[0] == 232 and pc+5+word(call.bytes, 1) == child, 'xref')
            links.append([hex(pc), call.bytes.hex(), hex(child)])
    return links


def symbols(folder):
    found = {}
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC':
                    continue
                name = sym.name
                if name == 'release':
                    key = OUTER
                elif '3row11release_row17h' in name:
                    key = ROW
                elif 'alloc..vec..Vec' in name and '4drop17h' in name and sym['st_size'] > 1:
                    key = VECTOR
                else:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size and
                        sec.name == '.text.'+name and key not in found, 'STT_FUNC')
                found[key] = (name, elf.get_section_by_name('.eh_frame').data())
    require(set(found) == {OUTER, VECTOR, ROW}, 'roles')
    return found


# Adapted from RE-009-i3910-slot-release for the wrapper, Vec and row frames.
def unwind(start, eh, src, lsda, dyn):
    pos, native = frames[start], target(start)[0]
    obj_pos = eh.index(src)
    oc = frame(eh, obj_pos+4-word(src, 4))
    c = pos+4-word(native, 4)
    tc = read(c, 4+word(read(c, 4), 0))
    record = dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                  cie=hex(c), source_cie=oc.hex(), target_cie=tc.hex())
    require(src[12:17] == native[12:17] and src[16] == (4 if start != ROW else 0), 'augmentation')
    skip = 17+src[16]
    pad = 0 if start == OUTER else 4
    require(src[skip:] == native[skip:]+bytes(pad), 'CFI padding')
    if start != ROW:
        require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0'
                and tc[18] == 0x9b, 'personality CIE')
        slot = c+19+word(tc, 19)
        require(dyn[slot] == ('relative', 0x5cad7b0), 'personality')
        addr = pos+17+word(native, 17)
        require(len(lsda) == (12 if start == OUTER else 32) and read(addr, len(lsda)) == lsda != read(addr+1, len(lsda)), 'LSDA')
        record.update(personality_slot=hex(slot), lsda=hex(addr), lsda_hex=lsda.hex())
    else:
        require(not lsda and tc == oc and tc[9:12] == b'zR\0', 'plain CIE')
    return record


def compare(folder, names, start):
    name, eh = names[start]
    raw, refs, src, ls = function(folder, name)
    _, body = target(start)
    count = {ROW: 1, VECTOR: 4, OUTER: 4}[start]
    require(len(raw) == len(body) and len(refs) == count, 'source size or RELA')
    record = unwind(start, eh, src, ls, dyn)
    roles = {'sdallocx': (9, 0x64df4a0), '_Unwind_Resume': (4, resume),
             names[ROW][0]: (4, ROW), names[VECTOR][0]: (4, VECTOR)}
    relocs, mask = [], set()
    expected = bytearray(raw)
    for off, (symbol, kind, add) in sorted(refs.items()):
        typ, dest = (9, 0x64df4c0) if symbol.endswith('16panic_in_cleanup') else roles[symbol]
        require(0 <= off <= len(raw)-4 and raw[off:off+4] == bytes(4) and kind == typ
                and add == -4, 'field')
        require(kind == 9 or raw[off-1] == 232, 'call opcode')
        mask.update(range(off, off+4))
        struct.pack_into('<i', expected, off, dest+add-start-off)
        relocs.append(dict(offset=off, symbol=symbol, type=kind, width=4, addend=add,
                           destination=hex(dest)))
    require(len(mask) == count*4 and expected == body, 'placement')
    require(expected != read(start+1, len(raw)) and expected[:-1] != body, 'boundaries')
    bad = bytearray(expected)
    for i in range(len(bad)):
        bad[i] ^= 1
        require(bad != body, 'bit flip')
        bad[i] ^= 1
    for i in refs:
        bad = expected.copy()
        struct.pack_into('<i', bad, i, word(bad, i)+1)
        require(bad != body, 'destination shift')
    equal = sum(a == b for a,b in zip(raw, body))
    print(folder.name, hex(start), 'raw', equal, '/', len(body), 'unmasked', len(body)-len(mask),
          'fields', len(refs), 'LSDA', len(ls), 'FDE', record['fde'])
    record.update(start=start, end=start+len(body), symbol=name, build=folder.name,
                  raw_equal=equal, target_sha256=sha(body), source_body_sha256=sha(raw),
                  relocations=relocs)
    return raw, record


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    require(sha((args.build/'allocator.rs').read_bytes()) ==
            '42d7d96cf1d5ebbc747b37ff7c507a649a73abf6274a961bf118a896fcb7f38a', 'allocator')
    require(dyn[0x64df4a0] == ('relative', 0x635de30) and
            dyn[0x64df4c0] == ('relative', 0x1680cab) and resume == 0x63f0a50, 'runtime')
    doc = dict(target_sha256=SHA, calls=trace(), records=[], controls=[], wrappers=[])
    registry = prior.load_registry(ROOT)['windows']
    blob = b''
    for variant, good, bad in [('both', ROW, VECTOR), ('single', VECTOR, ROW)]:
        folder = args.build/variant
        names = symbols(folder)
        wrapper, meta = compare(folder, names, OUTER)
        doc['wrappers'].append(dict(raw=wrapper.hex(), **meta))
        raw, record = compare(folder, names, good)
        for w in registry:
            if w['target'] == 'node115' and good < w['end'] and w['start'] < record['end']:
                require(w['id'] == WINDOW_PREFIX+format(good, 'x'), 'overlap')
        record['source_offset'] = len(blob)
        doc['records'].append(record)
        blob += raw
        neg, refs, fde, ls = function(folder, names[bad][0])
        if bad == VECTOR:
            native_frame, linked = target(bad)
            mask = {i+j for i in refs for j in range(4)}
            diffs = [i for i, b in enumerate(neg) if i not in mask and b != linked[i]]
            require(len(neg) == 164 and diffs == [16, 56, *range(79, 117)] and
                    neg[79:82] == bytes.fromhex('83f803') and
                    ls != read(frames[bad]+17+word(native_frame, 17), 32), 'loop negative')
            print('two buffers: loop differs at', len(diffs), 'non-RELA bytes and LSDA')
        else:
            require(len(neg) == 53 and not ls, 'short release')
            print('one buffer: row release 53 vs 56')
        doc['controls'].append(dict(build=variant, start=hex(bad), raw=neg.hex(), refs=refs,
                                    source_fde=fde.hex(), lsda=ls.hex()))
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, file)
    print('PASS mutation, destination and boundary controls. Separate configurations.', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r["start"], r["end"]
        label, dep = {VECTOR: ("Slot scan Vec Drop::drop, single buffer model", "rust-alloc"),
                      ROW: ("Slot scan row release, two buffer model", "rust-core")}[start]
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 sysroot with slot row types",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CFI and LSDA",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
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
