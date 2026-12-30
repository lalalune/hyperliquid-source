"""RE-009 #3910. Archive index transaction writer and the two store modes."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("rayon", HERE.parent/"RE-009-i3910-checkpoint-rayon/census.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from check import SHA, frame, prior, require, sha, word
from visitor import function, read

WINDOW_PREFIX = "node115-storage-archive-lookup-writer-"
CODE, STORE, FORWARD = 0x5b57740, 0x57c5120, 0x5b57860
HELPERS = {"write_map_len": (0x57ce100, 735), "write_array_len": (0x57ceba0, 735),
           "write_str": (0x57cf860, 1201), "write_uint": (0x57d00b0, 405)}
DATA = {"blockNumber": 0x93e70c, "index": 0x93e2a0}
ORDER = ["write_map_len", "write_array_len", "blockNumber", "write_str", "write_uint",
         "index", "write_str", "write_uint"]
probe.SIZE.update({CODE: 274, STORE: 1967, FORWARD: 406, **dict(HELPERS.values())})


def instructions(body, start):
    ins = list(probe.md.disasm(body, start))
    require(sum(i.size for i in ins) == len(body), "decode")
    return ins


def callers():
    links = []
    for addr, callee, sites in [(FORWARD, STORE, [0x5b57973]), (STORE, CODE, [0x57c54f8, 0x57c56b7])]:
        fde, body = probe.target(addr)
        ins = instructions(body, addr)
        direct = {i.address: i.bytes.hex() for i in ins if i.bytes[0] == 232
                  and i.address + 5 + word(i.bytes, 1) == callee}
        require(list(direct) == sites, "incoming")
        print(hex(addr), "->", hex(callee), [hex(i) for i in direct])
        links.append(dict(start=hex(addr), fde=fde.hex(), sha256=sha(body), to=hex(callee),
                          sites={hex(k): v for k, v in direct.items()}))
    code = {i.address: i for i in ins}
    for pc, expect in [(0x57c5492, "movzx eax, byte ptr [r14 + 0x40]"),
                       (0x57c5497, "cmp eax, 0x17"), (0x57c54ac, "jae 0x57c5663"),
                       (0x57c5663, "mov ecx, 0x1c800000"), (0x57c5668, "bt ecx, eax"),
                       (0x57c566b, "jae 0x57c54b2"), (0x57c54d5, "mov dword ptr [rsp + 0xb0], 0x400"),
                       (0x57c5694, "mov dword ptr [rsp + 0xb0], 0x1000400")]:
        i = code[pc]
        require(i.mnemonic + " " + i.op_str == expect, hex(pc))
        links[-1].setdefault("selector", {})[hex(pc)] = [i.bytes.hex(), expect]
    return links


def collect(folder):
    symbol, eh = probe.lookup(folder, "EvmTxLookup", True)
    require("9serialize17h" in symbol, "writer")
    raw, refs, src, lsda = function(folder, symbol)
    return raw, refs, src, lsda, symbol, eh


def main(args):
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    links = callers()
    folder = args.build/"limited"
    raw, refs, src, lsda, name, eh = collect(folder)
    native, body = probe.target(CODE)
    require(len(raw) == len(body) and not lsda and src[16] == 0, "extent")
    pos = probe.frames[CODE]
    cie = pos + 4 - word(native, 4)
    tc = read(cie, 4 + word(read(cie, 4), 0))
    oc = frame(eh, eh.index(src) + 4 - word(src, 4))
    require(tc == oc and tc[9:12] == b"zR\0" and src[:4]+src[12:] == native[:4]+native[12:], "CFI")
    by_end = {i.address+i.size-4: i for i in instructions(raw, 0)}
    registry = {w["start"]: w for w in prior.load_registry(ROOT)["windows"]}
    placed = bytearray(raw)
    masks, fields, gaps, bindings = set(), [], {}, {}
    for (off, (sym, kind, add)), role in zip(sorted(refs.items()), ORDER, strict=True):
        inst = by_end[off]
        require(add == -4 and raw[off:off+4] == bytes(4) and bindings.setdefault(role, sym) == sym, "field")
        if role in HELPERS:
            dest, size = HELPERS[role]
            require(kind == 4 and inst.bytes[0] == 232 and role+"17h" in sym, "call")
            if role not in gaps:
                w = registry[dest]
                require(role in w["label"] and sha(probe.target(dest)[1]) == w["target_body_sha256"], "child")
                child, child_refs, _, _ = function(folder, sym)
                require(len(child) != size, "revisit helper")
                gaps[role] = dict(prior=w["id"], target_length=size, raw=child.hex(), refs=child_refs)
                print(role, hex(dest), "unmatched", len(child), "/", size)
        else:
            dest = DATA[role]
            text, aux = probe.lookup(folder, sym, False)
            require(kind == 2 and inst.mnemonic == "lea" and "rip" in inst.op_str and aux is None
                    and text == role.encode() == read(dest, len(text)), "name")
        struct.pack_into("<i", placed, off, dest + add - CODE - off)
        masks.update(range(off, off+4))
        fields.append(dict(offset=off, symbol=sym, type=kind, width=4, addend=add, destination=hex(dest)))
    require(len(masks) == 32 and placed == body, "placement")
    hits = []
    for addr, fde in probe.frames.items():
        if word(read(fde, 16), 12) == len(raw):
            if all(i in masks or a == b for i, (a,b) in enumerate(zip(raw, read(addr, len(raw))))):
                hits.append(addr)
    require(hits == [CODE] and placed[:-1] != body and placed != read(CODE+1, len(body)), "bounds")
    for i in range(len(raw)):
        placed[i] ^= 1
        require(placed != body, "bit flip")
        placed[i] ^= 1
    for i in refs:
        bad = placed.copy()
        struct.pack_into("<i", bad, i, word(bad, i)+1)
        require(bad != body, "redirect")
    alt, alt_refs, alt_fde, _, _, _ = collect(args.build/"default")
    require(len(alt) != len(body), "default import limit")
    changes = [i for i,(a,b) in enumerate(zip(raw, body)) if a != b]
    count = len(raw)-len(changes)
    print(hex(CODE), "raw", count, "/", len(raw), "unmasked", len(raw)-len(masks),
          "placed", len(placed), "default import limit", len(alt))
    print("PASS unique, 274 flips, 8 redirects, shift, truncation, field names, CIE and CFI", sha(raw))
    record = dict(start=CODE, end=CODE+len(raw), symbol=name, raw_equal=count, differences=changes,
                  source_offset=0, source_body_sha256=sha(raw), target_sha256=sha(body), relocations=fields,
                  fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(), cie=hex(cie), cie_hex=tc.hex())
    doc = dict(target_sha256=SHA, callers=links, records=[record], helper_gaps=gaps,
               default_import=dict(raw=alt.hex(), fields=alt_refs, fde=alt_fde.hex()))
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(buf)
        require((HERE/file).read_bytes() == buf, file)
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Archive transaction lookup MessagePack serializer'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO serde 1.0.230 rmp-serde 1.3.0",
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
