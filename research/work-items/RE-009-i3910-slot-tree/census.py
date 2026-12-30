"""RE-009 #3910. Bind a slot-key tree search to its write path."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'research/work-items/RE-009-i3910-checkpoint-rayon'))
from census import SHA, dyn, frame, frames, function, lookup, md, prior, read, require, secs, sha, word

WINDOW_PREFIX = 'node115-storage-slot-tree-'
VA, SIZE, SLOT = 0x35bfa90, 389, 0x64dfb50


def extent(va, size):
    pos = frames[va]
    fde = read(pos, 4+word(read(pos, 4), 0))
    require(pos+8+word(fde, 8) == va and word(fde, 12) == size, 'target FDE')
    return fde, read(va, size)


def callers():
    links = []
    for va, n, expected in [(0x3c287d0, 689, {0x3c28a6b: 0x3d49270}),
                            (0x3d49270, 2021, {0x3d49330: VA, 0x3d49419: 0x3704210,
                                              0x3d49937: 0x3d5eba0})]:
        _, body = extent(va, n)
        ins = list(md.disasm(body, va))
        require(sum(i.size for i in ins) == n, 'caller decode')
        calls = {i.address: i.address+5+word(i.bytes, 1) for i in ins
                 if i.address in expected and i.bytes[0] == 232}
        require(calls == expected, 'caller edge')
        for site, dst in calls.items():
            print(hex(site), read(site, 5).hex(), '->', hex(dst))
        links.append(dict(start=va, length=n, fde=hex(frames[va]), sha256=sha(body), edges=calls))
    base = secs['.text']['address']
    data = read(base, secs['.text']['size'])
    sites = [base+m.start() for m in re.finditer(b'\xe8', data[:-4])
             if base+m.start()+5+word(data, m.start()+1) == VA]
    require(sites == [0x3d49330], 'additional direct calls')
    return links


def extract(folder, native):
    name, eh = lookup(folder, '11search_tree17h', True)
    raw, refs, fde, ls = function(folder, name)
    require(len(raw) == SIZE and refs == {60: ('memcmp', 9, -4)}
            and raw[57:64] == bytes.fromhex('488b2d00000000'), 'object or relocation')
    require(len(fde) == len(native) == 76 and fde[12:] == native[12:] and not ls, 'CFI')
    oc = frame(eh, eh.index(fde)+4-word(fde, 4))
    cie = frames[VA]+4-word(native, 4)
    require(oc == read(cie, len(oc)) and oc[9:12] == b'zR\0', 'CIE')
    return raw, dict(symbol=name, source_fde=fde.hex(), source_body_sha256=sha(raw),
                     cie=hex(cie), cie_bytes=oc.hex())


def same(raw, target, dest=SLOT):
    if len(raw) != SIZE or len(target) != SIZE or any(raw[60:64]):
        return False
    return raw[:60]+struct.pack('<i', dest-4-VA-60)+raw[64:] == target


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    fde, body = extent(VA, SIZE)
    raw, r = extract(args.build/'normal', fde)
    wide, control = extract(args.build/'wide', fde)
    # Follow the caller relocation, since this object set has three searches.
    store = args.build/'store'
    parent, rels, pf, pl = function(store, 'slot')
    (k, (search, kind, add)), = [(off, item) for off, item in rels.items()
                                 if '11search_tree17h' in item[0]]
    require(len(parent) == word(pf, 12) == 1917 and (k, kind, add) == (193, 4, -4)
            and parent[k-1:k+4] == b'\xe8'+bytes(4), 'slot search call')
    child, links, cf, cl = function(store, search)
    require(child == raw and links == {60: ('memcmp', 9, -4)}
            and cf[12:] == fde[12:] and not cl, 'store search mismatch')
    r['store'] = dict(raw=parent.hex(), target_length=2021, source_length=len(parent),
                      fields=[[off, sym.split('.llvm.')[0], t, a]
                              for off, (sym, t, a) in sorted(rels.items())],
                      fde=pf.hex(), lsda=pl.hex(), search=search, search_fde=cf.hex())
    print('Store', len(parent), 'vs 2021, call at', hex(k-1), 'same search object bytes')
    require(dyn[SLOT] == ('glob', 'memcmp') and same(raw, body), 'placement')
    require(not same(raw, body, SLOT+1) and not same(raw, read(VA+1, SIZE))
            and not same(raw[:-1], body) and not same(raw, body[:-1]), 'boundaries')
    for k in range(SIZE):
        bad = bytearray(raw)
        bad[k] ^= 1
        require(not same(bad, body), 'accepted object mutation')
    diffs = [i for i in range(SIZE) if raw[i] != body[i]]
    negative = [i for i in range(SIZE) if raw[i] != wide[i]]
    require(diffs == [60, 62, 63] and not same(wide, body)
            and negative == [67, *range(78, 96), 299], 'layout control')
    folder = args.build/'limbs'
    name, _ = lookup(folder, '11search_tree17h', True)
    alt, rel, af, ls = function(folder, name)
    require(len(alt) == word(af, 12) == 352 and not ls and rel == {109: ('memcmp', 9, -4)}
            and not same(alt, body), 'limb-first control')
    r['limbs_first'] = dict(symbol=name, source_fde=af.hex(), raw=alt.hex(),
                            sha256=sha(alt), length=len(alt), fields=rel)
    print('Limb array first', len(alt), 'vs', SIZE, 'extent mismatch')
    code = list(md.disasm(body, VA))
    starts = {i.address for i in code}
    require(sum(i.size for i in code) == SIZE and all(int(i.op_str, 16) in starts
            for i in code if i.mnemonic.startswith('j')), 'CFG')
    require([(i.address, i.op_str) for i in code if i.mnemonic == 'call']
            == [(0x35bfb19, 'rbp')], 'indirect call')
    hits = []
    for va, pos in frames.items():
        if word(read(pos, 16), 12) != SIZE:
            continue
        b = read(va, SIZE)
        if b[:60]+b[64:] == raw[:60]+raw[64:]:
            hits.append(va)
    require(hits == [VA], 'alternate placements')
    for w in prior.load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and w['start'] < VA+SIZE and VA < w['end']:
            require(w['id'] == WINDOW_PREFIX+format(VA, 'x'), 'overlap '+w['id'])
    control.update(raw=wide.hex(), differences_from_normal=negative)
    r.update(start=VA, end=VA+SIZE, target_sha256=sha(body), source_offset=0,
             fde=hex(frames[VA]), target_fde=fde.hex(), differences=diffs,
             raw_equal=SIZE-len(diffs), unmasked=SIZE-4, hits=hits, callers=callers(),
             wide=control, relocations=[dict(offset=60, width=4, symbol='memcmp',
                                             type=9, addend=-4, destination=hex(SLOT))])
    doc = dict(target_sha256=SHA, records=[r])
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', raw)]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, file)
    print(hex(VA), 'FDE', hex(frames[VA]), 'unique, 386/389 raw, 385/385 outside GOTPCREL')
    print('CIE and CFI equal, memcmp', hex(SLOT), 'wide rejected at', negative)
    print('PASS 389 object mutations, wrong lengths, shift and binding', sha(raw))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'BTreeMap slot write search with 20-byte address and U256'
        dep = 'rust-alloc'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO alloc with ruint 1.20.0",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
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
    require(len(new) == 1, "registered rows")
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
