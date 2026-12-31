"""RE-011 #3918. Static comparisons of existing JSON wire fields. MIT."""
import argparse
import json
from pathlib import Path
import runpy
import struct
from io import BytesIO

from elftools.elf.elffile import ELFFile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-011-evm-compact-5b63c30/census.py"))
outer, elf, old, shared, sha, rel = (base[k] for k in ("outer", "elf", "old", "shared", "sha", "rel"))

WINDOW_PREFIX = "node115-evm-wire-json-"
TX, PRETTY = 0x5b61290, 0x5b62270
CASES = {
    TX: ("compact-2", "Compact TransactionWire", 4057, "TransactionWire$GT$9serialize"),
    PRETTY: ("pretty-2", "Pretty TransactionWire", 6445, "TransactionWire$GT$9serialize"),
    0x4effcf0: ("compact-3", "Compact optional u64", 359, "8optional9serialize"),
    0x4f00310: ("compact-3", "Compact u64", 271, "8quantity9serialize"),
    0x4f00650: ("compact-3", "Compact u128", 283, "4wide9serialize"),
    0x4effe60: ("pretty-3", "Pretty optional u64", 359, "8optional9serialize"),
    0x4f00420: ("pretty-3", "Pretty u64", 271, "8quantity9serialize"),
    0x4f00530: ("pretty-3", "Pretty u128", 283, "4wide9serialize"),
}
TAGS = ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"]
KEYS = dict(zip([0x93e384, 0x93e38d, 0x93e394, 0x93e39b, 0x93e3a2], TAGS))
KEYS.update({0x93e377: "chainId", 0x93e37e: "nonce", 0x93e4a1: "gas",
             0x93e4b2: "maxFeePerGas", 0x93e4a4: "to", 0x93e4a6: "value",
             0x93e4ab: "input", 0x93e4dc: "blobVersionedHashes", 0x459ac8: "gasPrice"})
outer["DATA"].update({d: s.encode() for d, s in KEYS.items()})
outer["DATA"].update({0x919a23: bytes.fromhex("c12000806000"),
                      0x9198f6: b"called `Result::unwrap()` on an `Err` value"})
SITES = [(0x506a2b0, 0x506a36a, "jmp", TX), (0x5b640d0, 0x5b641a3, "call", PRETTY),
         (TX, 0x5b613a0, "call", 0x507add0), (TX, 0x5b614ab, "call", 0x506b3e0),
         (TX, 0x5b61556, "call", 0x5076580), (0x506b3e0, 0x506b49a, "jmp", 0x4f00310),
         (0x5076580, 0x507663a, "jmp", 0x4f00650), (0x507add0, 0x507ae8a, "jmp", 0x4effcf0),
         (PRETTY, 0x5b627db, "call", 0x4f00420), (PRETTY, 0x5b630b6, "call", 0x4effe60),
         (PRETTY, 0x5b6318e, "call", 0x4f00530)]
CALLS = {0x5963a10: "do_reserve_and_handle", 0x50a3510: "format_escaped_str_contents",
         0x510d230: "13serialize_key", 0x5b56530: "10end_object", 0x5b67e00: "3end",
         0x4fb1800: "LowerHex", 0x4fb1750: "LowerHex",
         **{a: CASES[a][3] for a in (0x4f00420, 0x4f00530, 0x4effe60)},
         **{a: "15serialize_entry" for a in (
             0x507add0, 0x506b3e0, 0x5076580, 0x5091f70, 0x507dfb0, 0x507a4c0, 0x5074410,
             0x50750d0, 0x50821b0, 0x508fbc0, 0x50a0c90, 0x506c610, 0x506aac0)},
         **{a: "15serialize_field" for a in (
             0x5b66d40, 0x5b671c0, 0x5b66860, 0x5b66f60, 0x5b66f20, 0x5b67d40,
             0x5b66bf0, 0x5b666c0, 0x5b66390, 0x5b674f0, 0x5b67940, 0x5b66170)}}
GOT = {0x64df730: (0x1680e60, "5panic"), 0x64df520: (0x1681da0, "panic_const_add_overflow"),
       0x64e0b08: (0x5c54800, "6syntax"), 0x64df6f0: (0x1680500, "fmt5write"),
       0x64df6a0: (0x1680c30, "unwrap_failed"), 0x64df508: (None, "memcpy")}


def select(objects, a):
    tag = CASES[a][3]
    result, = [(o, f) for o in objects for f in o.funcs if tag in f[0]]
    return result


FIELD_NAMES = {0x93e4be: b"maxPriorityFeePerGas", 0x93e4d2: b"accessList",
               0x93e4ef: b"authorizationList", 0x93e4a4: b"to", 0x455de0: b"maxFeePerBlobGas"}
outer["DATA"].update(FIELD_NAMES)


def auxiliary(t, objects, obj, s, d):
    q, (j, pos, _) = old["resolve"](objects, obj, s)
    # LLVM may alias several field wrapper symbols to one section.
    aliases = [f for f in q.funcs if f[3:] == (j, pos)]
    _, code, fields, _, _ = aliases[0]
    assert all(f[1] == code for f in aliases)
    assert CALLS[d] in old["symbol_key"](obj, s)
    target = t.read(d, t.fde[d]-d)
    row = dict(address=d, source_size=len(code), target_size=len(target),
               source_sha=sha(code), target_sha=sha(target))
    if len(code) == len(target):
        changes, _ = shared["compare"](code, target, fields)
        row.update(raw_unequal=changes, fields=[
            dict(offset=x, kind=k, symbol=old["symbol_key"](q, sub), target=rel(t, d+x))
            for x, k, sub, _ in fields])
    if CALLS[d] == "15serialize_field":
        names = []
        for x, k, sub, _ in fields:
            if k == 2:
                va = rel(t, d+x)
                outer["constant"](t, objects, q, sub, va)
                if va in FIELD_NAMES:
                    names.append(FIELD_NAMES[va].decode())
        assert len(names) == 1
        print(f"{d:#x} field {names[0]}")
    return row


def table(t, objects, o, s, d, a, section, boundaries):
    q, (j, off, _) = old["resolve"](objects, o, s)
    assert off == 0 and q.bytes(j) == bytes(20)
    entries = []
    raw = t.read(d, 20)
    for index, delta in enumerate(struct.unpack("<5i", raw)):
        x = index*4
        k, sub, add = q.relocs[j][x]
        owner, (sec, pos, _) = old["resolve"](objects, q, sub, add-x)
        assert k == 2 and owner is o and sec == section
        assert a+pos == d+delta and a+pos in boundaries
        entries.append(dict(tag=TAGS[index], rel32=delta, target=a+pos, addend=add))
    return dict(address=d, raw=raw.hex(), entries=entries)


def descriptor(t, objects, o, s, d):
    q, (j, off, _) = old["resolve"](objects, o, s)
    n = {0x649fc48: 24, 0x649f930: 32, 0x64a1d98: 48, 0x64a1df8: 48}[d]
    raw = t.read(d, n)
    assert q.bytes(j)[off:off+n] == raw
    result = dict(address=d, raw=raw.hex(), pointers=[])
    offsets = [0] if n == 24 else list(range(24, n, 8))
    for x in offsets:
        k, sub, add = q.relocs[j][off+x]
        assert k == 1
        dest = t.rel[d+x]
        if n == 24:
            src, (sec, p, _) = old["resolve"](objects, q, sub, add)
            path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/support/serde.rs"
            assert src.bytes(sec)[p:p+64] == t.read(dest, 64) == path
            assert struct.unpack("<QII", raw[8:]) == (64, 48, 10)
            result["path"] = path.decode()
        else:
            assert add == 0 and dest in t.fde
        result["pointers"].append(dict(offset=x, symbol=old["symbol_key"](q, sub),
                                       addend=add, target=dest))
    return result
def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        w = dict(id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
                 label=f"{r['name']} JSON ({a:#x})",
                 start=a, end=r["end"], target_body_sha256=r["target_sha"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"],
                             length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO wire reconstruction", evidence=ev,
                 boundary_basis="Complete #115 FDE, CFI, archive writer edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if a not in (TX, PRETTY):
            w["dependency"] = "vendored-crates"
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def inspect(t, md, objects, a, offset):
    profile, name, size, _ = CASES[a]
    obj, (symbol, code, fields, sec, pos) = select(objects, a)
    assert not pos and obj.bytes(sec) == code and len(code) == size
    assert t.starts.count(a) == 1 and t.fde[a] == a+size
    raw = t.read(a, size)
    changes, mask = shared["compare"](code, raw, fields)
    frame = shared["frames"]["unwind"](t, a, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-a: i for i in ins}
    data, helpers, got, rels, refs = {}, {}, {}, [], {}
    for x, k, sub, add in fields:
        d = rel(t, a+x)
        token = old["symbol_key"](obj, sub)
        assert refs.setdefault(token, d) == d
        i = ends[x+4]
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            assert i.mnemonic == ("lea" if k == 2 else "mov" if d == 0x64df508 else "call")
        if k == 9:
            dest, role = GOT[d]
            assert role in token and t.rel.get(d) == dest
            got[d] = dest if dest else role
        elif d in CALLS:
            if token not in helpers:
                helpers[token] = auxiliary(t, objects, obj, sub, d)
        elif d in (0x93e1fc, 0x93e210):
            assert x == fields[0][0]
            data[d] = table(t, objects, obj, sub, d, a, sec, {i.address for i in ins})
        elif d in (0x649fc48, 0x649f930, 0x64a1d98, 0x64a1df8):
            data[d] = descriptor(t, objects, obj, sub, d)
        else:
            data[d] = outer["constant"](t, objects, obj, sub, d)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    if a in (TX, PRETTY):
        assert KEYS.keys() <= data.keys()
    base["controls"](code, raw, rels, mask, t.read(a+1, size))
    print(f"{a:#x} {name} raw={size-len(changes)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    for d, n, m in sorted({(h["address"], h["source_size"], h["target_size"]) for h in helpers.values()}):
        print(hex(d), n, m, "equal outside fields" if n == m else "extent mismatch")
    return code, dict(start=a, end=a+size, source_offset=offset, symbol=symbol, name=name,
                      profile=profile, target_hex=raw.hex(), target_sha=sha(raw),
                      source_body_sha256=sha(code), raw_unequal=changes, relocations=rels,
                      helpers=helpers, data=list(data.values()), got=got, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("suffix")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    image = ELFFile(BytesIO(t.raw))
    reloc = image.get_section_by_name(".rela.dyn")
    slot, = [r for r in reloc.iter_relocations() if r["r_offset"] == 0x64df508]
    assert slot["r_info_type"] == 6
    assert image.get_section_by_name(".dynsym").get_symbol(slot["r_info_sym"]).name == "memcpy"
    edges = []
    for start, pc, op, dest in SITES:
        assert start <= pc <= t.fde[start]-5
        i = list(md.disasm(t.read(start, pc+5-start), start))[-1]
        assert (i.address, i.mnemonic, i.imm_size, i.operands[0].imm) == (pc, op, 4, dest)
        edges.append(dict(parent=start, site=pc, raw=i.bytes.hex(), target=dest))
    bodies, rows = bytearray(), []
    for profile in ("compact-2", "pretty-2", "compact-3", "pretty-3"):
        normal = outer["load"](args.folder / f"{profile}-{args.suffix}")
        for a in CASES:
            if CASES[a][0] != profile:
                continue
            body, row = inspect(t, md, normal, a, len(bodies))
            if a in (TX, PRETTY):
                wrong = outer["load"](args.folder / f"{profile}-key")
                assert body == select(wrong, a)[1][1]
                try:
                    inspect(t, md, wrong, a, len(bodies))
                except ValueError as exc:
                    assert str(exc).endswith("b'LegacX'")
                    print("reject unchanged code", exc)
                else:
                    raise AssertionError("accepted renamed tag")
            rows.append(row)
            bodies.extend(body)
    for left, right in zip(rows[2:5], rows[5:], strict=True):
        assert left["source_body_sha256"] == right["source_body_sha256"]
        for r, s in zip(left["relocations"], right["relocations"], strict=True):
            assert (r["offset"], r["target"]) == (s["offset"], s["target"])
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
