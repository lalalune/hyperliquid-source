"""RE-009 #3910. Trace three checkpoint folds through Rayon to the row consumers."""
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

WINDOW_PREFIX = 'node115-storage-checkpoint-rayon-'
# scan, fold, extend, bridge, row consumer, registry worker, encoder
LANES = {
    'slot': (0x3d4a640, 0x3d4c090, 0x3d9da90, 0x3ebe950, 0x43d7470, 0x3b918a0, 0x3c29370),
    'account': (0x3d4acf0, 0x3d4be10, 0x3d9c4c0, 0x3ebe630, 0x43d79b0, 0x3b91300, 0x3c29090),
    'contract': (0x3d4b410, 0x3d4bb90, 0x3d9d480, 0x3ec15a0, 0x43d7720, 0x3b91bd0, 0x3c29210),
}
LIST = 0x35c3a40
SIZE = {LIST: 243}
for group, scan_len, row_len in zip(LANES.values(), (1700, 1820, 1918), (688, 656, 656)):
    SIZE.update(zip(group, (scan_len, 639, 769, 790, row_len)))
GOT = {0x64e4e70: ('global_registry', 0x5bbc210), 0x64df520: ('panic_const_add_overflow', 0x1681da0),
       0x64df4a0: ('sdallocx', 0x635de30), 0x64df508: ('memcpy', 'memcpy'),
       0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64e8c78: ('8grow_one', 0x43bd320),
       0x64df6b8: ('panic_fmt', 0x1680e80), 0x64df480: ('malloc', 0x6355830),
       0x64df490: ('handle_alloc_error', 0x141e251)}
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


def trace(group):
    scan, fold, extend, bridge, consume, _, encoder = group
    links = []
    for va, child, count in [(scan, fold, 2), (fold, extend, 1), (extend, bridge, 1),
                             (bridge, consume, 1), (bridge, LIST, 1),
                             (consume, encoder, 1), (consume, 0x36c6100, 1)]:
        _, body = target(va)
        ins = list(md.disasm(body, va))
        require(sum(i.size for i in ins) == len(body), 'decode')
        calls = [[hex(i.address), i.bytes.hex(), hex(child)] for i in ins
                 if i.bytes[0] == 232 and i.address+5+word(i.bytes, 1) == child]
        require(len(calls) == count, 'xref')
        links.extend(calls)
    return links


def lookup(folder, key, role):
    hits = []
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                idx = s['st_shndx']
                if not isinstance(idx, int):
                    continue
                section = obj.get_section(idx)
                if role:
                    if key not in s.name or s['st_info']['type'] != 'STT_FUNC':
                        continue
                    require(section.name == '.text.'+s.name and s['st_value'] == 0 and
                            s['st_size'] == section.data_size, 'STT_FUNC')
                    hits.append((s.name, obj.get_section_by_name('.eh_frame').data()))
                elif (s.name or section.name) == key:
                    require(s['st_value'] == 0, 'data start')
                    payload = section.data()
                    rel = obj.get_section_by_name('.rela'+section.name)
                    if rel:
                        r = one(rel.iter_relocations())
                        require((r['r_offset'], r['r_info_type'], r['r_addend']) == (0,1,0), 'ABS64')
                        ptr = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                        path_bytes = obj.get_section(ptr['st_shndx']).data()[ptr['st_value']:]
                        hits.append((payload, path_bytes[:int.from_bytes(payload[8:16], 'little')]))
                    else:
                        hits.append((payload, None))
    return one(hits)


def constant(folder, symbol, dest):
    buf, path = lookup(folder, symbol, False)
    native = read(dest, len(buf))
    if dest == 0x7a160f:
        require(buf == native == b'mid > len' and path is None, 'split panic')
        return dict(literal=buf.hex())
    ptr = dyn[dest]
    require(ptr[0] == 'relative' and len(buf) == 24 and buf[:8] == native[:8] == bytes(8), 'path')
    text = read(ptr[1], word(native, 8))
    if dest == 0x647a740:
        require(text == path and path.endswith(b'/core/src/iter/traits/accum.rs') and
                buf == native and buf[16:] == struct.pack('<II',204,1), 'accum')
    else:
        require(dest == 0x646f030 and text.endswith(b'z_vendor/rayon/src/slice/mod.rs') and
                path.endswith(b'rayon-1.10.0/src/slice/mod.rs') and
                buf[16:] == native[16:] == struct.pack('<II',843,40), 'rayon slice')
    return dict(source_location=buf.hex(), linked_location=native.hex(), path_va=hex(ptr[1]),
                source_path=path.decode(), target_path_sha256=sha(text))


def unwind(start, eh, src, lsda, dyn):
    pos, native = frames[start], target(start)[0]
    obj_pos = eh.index(src)
    oc = frame(eh, obj_pos+4-word(src, 4))
    c = pos+4-word(native, 4)
    tc = read(c, 4+word(read(c, 4), 0))
    record = dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
              cie=hex(c), source_cie=oc.hex(), target_cie=tc.hex())
    require(src[12:17] == native[12:17] and src[16] == 4, 'augmentation')
    skip = 17+src[16]
    pad = len(src) - len(native)
    require(pad in (0,4) and src[skip:] == native[skip:]+bytes(pad), 'CFI padding')
    require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0'
            and tc[18] == 0x9b, 'personality CIE')
    slot = c+19+word(tc, 19)
    require(dyn[slot] == ('relative', 0x5cad7b0), 'personality')
    addr = pos+17+word(native, 17)
    require(len(lsda) == {769:56,790:24,243:28}[SIZE[start]] and read(addr, len(lsda)) == lsda != read(addr+1, len(lsda)), 'LSDA')
    record.update(personality_slot=hex(slot), lsda=hex(addr), lsda_hex=lsda.hex())
    return record


def compare(folder, group, start, key):
    _, _, extend, bridge, consume, worker, _ = group
    name, eh = lookup(folder, key, True)
    raw, refs, src, ls = function(folder, name)
    _, body = target(start)
    count = {extend: 15, bridge: 14, LIST: 7}[start]
    require(len(raw) == len(body) and len(refs) == count, 'source size or RELA')
    record = unwind(start, eh, src, ls, dyn)
    direct = {0x5bbd780:'9call_once', bridge:'6helper17h', 0x43bd910:'do_reserve_and_handle',
              0x4591af0:'4drop17h', resume:'_Unwind_Resume', consume:'12consume_iter',
              LIST:'8complete17h', worker:'9in_worker'}
    order = {
        extend:[0x5bbd780,0x64e4e70,bridge,0x647a740,0x64df520,0x64df4a0,0x64df508,
                0x64df4a0,0x43bd910,0x43bd910,0x64df4a0,0x4591af0,0x4591af0,resume,0x64df4c0],
        bridge:[0x64df508,consume,0x64e8c78,0x64df508,LIST,0x5bbd780,0x64e4e70,worker,
                0x64df4a0,0x7a160f,0x646f030,0x64df6b8,0x64df4a0,resume],
        LIST:[0x64df480,0x64df4a0,0x64df490,0x64df4a0,0x4591af0,resume,0x64df4c0],
    }
    relocs, mask = [], set()
    expected = bytearray(raw)
    ins = {i.address+i.size-4:i for i in md.disasm(raw,0)}
    for (off, (symbol, kind, add)), dest in zip(sorted(refs.items()),order[start], strict=True):
        extra = {}
        if dest in direct:
            require(kind == 4 and direct[dest] in symbol and ins[off].bytes[0] == 232, 'PLT32')
        elif dest in GOT:
            label, value = GOT[dest]
            mode = 'glob' if isinstance(value,str) else 'relative'
            require(kind == 9 and label in symbol and dyn[dest] == (mode,value)
                    and 'rip' in ins[off].op_str, 'GOTPCREL')
            extra['binding'] = [mode, value if mode == 'glob' else hex(value)]
        else:
            require(kind == 2 and ins[off].mnemonic == 'lea', 'PC32')
            extra = constant(folder,symbol,dest)
        require(0 <= off <= len(raw)-4 and raw[off:off+4] == bytes(4) and add == -4, 'field')
        mask.update(range(off, off+4))
        struct.pack_into('<i', expected, off, dest+add-start-off)
        relocs.append(dict(offset=off, symbol=symbol, type=kind, width=4, addend=add,
                           destination=hex(dest), **extra))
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
    require(resume == 0x63f0a50, 'resume')
    doc = dict(target_sha256=SHA, calls={}, records=[], controls=[])
    registry = prior.load_registry(ROOT)['windows']
    blob = b''
    distinct = {}
    for lane, group in LANES.items():
        _, fold, extend, bridge, consume, _, _ = group
        doc['calls'][lane] = trace(group)
        a, b = (args.build/(lane+suffix) for suffix in ('12','24'))
        for folder, va, key in [(a,extend,'10par_extend17h'), (b,bridge,'6helper17h'),
                                (b,LIST,'extend..ListVecFolder$LT$T$GT$$u20$as$u20$rayon..iter..plumbing..Folder$LT$T$GT$$GT$8complete17h')]:
            raw, record = compare(folder,group,va,key)
            if va in distinct:
                require(va == LIST and distinct[va] == raw, 'shared list completion')
                continue
            distinct[va] = raw
            if va == LIST:
                held = one(w for w in registry if w['target']=='node115' and w['start']==LIST)
                require(held['id']=='node115-i3929-hse-35c3a40' and held['end']==LIST+243,'prior')
                doc['shared'] = dict(raw=raw.hex(), prior=held['id'], **record)
                continue
            for w in registry:
                if w['target'] == 'node115' and va < w['end'] and w['start'] < record['end']:
                    require(w['id'] == WINDOW_PREFIX+format(va,'x'), 'overlap '+w['id'])
            record['source_offset'] = len(blob)
            record['role'] = lane+(' extend' if va == extend else ' bridge')
            doc['records'].append(record)
            blob += raw
        for folder, va, key in [(a,fold,'5apply17h'), (b,consume,'12consume_iter17h'),
                                (b,extend,'10par_extend17h')]:
            name, _ = lookup(folder,key,True)
            raw, refs, fde, ls = function(folder,name)
            require(len(raw) != SIZE[va] and word(fde,12) == len(raw), 'negative extent')
            print(folder.name,hex(va),'unmatched',len(raw),'vs',SIZE[va])
            # ThinLTO appends a build-specific decimal suffix to local symbol names.
            refs = {i: (s.split(".llvm.")[0], k, a) for i,(s,k,a) in refs.items()}
            doc['controls'].append(dict(start=va,build=folder.name,symbol=name,raw=raw.hex(),
                                        refs=refs,fde=fde.hex(),lsda=ls.hex()))
    require(len(distinct) == 7 and len(set(distinct.values())) == 5, 'duplicate accounting')
    print('raw equal',sum(r['raw_equal'] for r in doc['records']),'of',len(blob))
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
        start, end = r['start'], r['end']
        label = 'Rayon 1.10.0 checkpoint '+r['role']
        dep = 'vendored-crates'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO Rayon with checkpoint row models",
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
    require(len(new) == 6, "registered rows")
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
