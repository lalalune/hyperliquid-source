"""RE-011 #3918, node #115. Pretty JSON chain identifier and map entry control."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
support = runpy.run_path("research/work-items/RE-011-evm-hyper-drop-3030f20/census.py")
elf, frames, old, sha = (support[k] for k in ("elf", "frames", "old", "sha"))
WINDOW_PREFIX = "node115-evm-chain-json-"
CHAIN = 0x44caa00
ENTRY = 0x466e100
RESERVE = 0x43bd910
KEY = 0x4713ba0
GOT = {0x64df848: ("panic_const_sub_overflow", 0x1681e40),
       0x64df520: ("panic_const_add_overflow", 0x1681da0),
       0x64df730: ("5panic", 0x1680e60), 0x64df508: ("memcpy", None)}
LOC = {0x648c650: ("itoa/src/lib.rs", 215, 1), 0x6493ad0: ("serde_json/src/ser.rs", 664, 42)}
DIGITS = b"".join(b"%02d" % i for i in range(100))
DATA = {0x7d323d: DIGITS, 0x7db8e6: b"internal error: entered unreachable code"}
EDGES = {CHAIN: [0x7d323d]*3 + [0x64df508, RESERVE, 0x648c650, 0x64df848, 0x648c650, 0x64df520],
         ENTRY: [KEY, CHAIN, 0x7db8e6, 0x6493ad0, 0x64df730, RESERVE]}


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    r, = records
    assert r["start"] == CHAIN
    w = dict(id=WINDOW_PREFIX + f"{CHAIN:x}", component="evm", target="node115",
             label="Pretty JSON destination_chain_id newtype (0x44caa00)",
             start=CHAIN, end=r["end"], target_body_sha256=r["target_sha"],
             source=dict(path=src, encoding="binary", offset=0, length=r["end"]-CHAIN,
                         body_sha256=r["source_body_sha256"]),
             source_kind="Rust 1.95.0 ThinLTO reconstruction", evidence=ev,
             boundary_basis="Full #115 FDE and CFI, two E8 callers and equal STT_FUNC",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


def load(folder):
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_send.evm_send*.rcgu.o"))]
    def select(tag):
        row, = [(o, f) for o in objects for f in o.funcs if "5Chain" in f[0]
                and "15PrettyFormatter" in f[0] and tag in f[0]]
        return row
    return objects, {CHAIN: select("9serializeQ"), ENTRY: select("15serialize_entry")}


def data_ref(t, objects, o, sym, dest):
    q, (j, pos, _) = old["resolve"](objects, o, sym)
    if dest in DATA:
        value = DATA[dest]
        assert q.bytes(j)[pos:pos+len(value)] == t.read(dest, len(value)) == value
        return dict(raw=value.hex())
    suffix, line, col = LOC[dest]
    path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/" + suffix).encode()
    value = q.bytes(j)[pos:pos+24]
    assert value == t.read(dest, 24) == struct.pack("<QQII", 0, len(path), line, col)
    kind, ref, add = q.relocs[j][pos]
    assert kind == 1
    owner, (sec, off, _) = old["resolve"](objects, q, ref, add)
    assert owner.bytes(sec)[off:off+len(path)] == t.read(t.rel[dest], len(path)) == path
    return dict(raw=value.hex(), path=path.decode(), pointer=t.rel[dest], addend=add)


def compare_cie(t, obj, section, frame):
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, sym, add) in obj.relocs[eh].items()
          if k == 2 and sym["st_shndx"] == section and add == 0]
    program = obj.bytes(eh)
    cie = x-4-struct.unpack_from("<I", program, x-4)[0]
    size = 4+struct.unpack_from("<I", program, cie)[0]
    assert size == 24 and 0 <= cie <= x-8-size and program[cie+9:cie+12] == b"zR\0"
    fde = int(frame["fde"], 16)
    addr = fde+4-int.from_bytes(t.read(fde+4, 4), "little")
    assert addr == 0xca6ed8 and t.read(addr, size) == program[cie:cie+size]
    frame.update(cie=hex(addr), cie_bytes=program[cie:cie+size].hex())


def measure(t, md, objects, selected, a):
    o, (name, body, fields, sec, pos) = selected[a]
    assert pos == 0 and o.bytes(sec) == body and t.starts.count(a) == 1
    assert t.fde[a] == a + {CHAIN: 427, ENTRY: 151}[a]
    raw = t.read(a, t.fde[a]-a)
    diff, mask = support["compare"](body, raw, fields)
    frame = frames["unwind"](t, a, o, sec)
    assert frame["lsda"] is None
    compare_cie(t, o, sec, frame)
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == len(body)
    ends = {i.address+i.size-a: i for i in ins}
    symbols, rels, data, calls = {}, [], {}, {}
    for (x, k, s, add), d in zip(fields, EDGES[a], strict=True):
        key = old["symbol_key"](o, s)
        assert symbols.setdefault(key, d) == d and frames["rel"](t, a+x) == d
        i = ends[x+4]
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            assert t.starts.count(d) == 1
            child, fn = old["fn_at"](objects, o, s)
            target = t.read(d, t.fde[d]-d)
            row = dict(symbol=fn[0], target_length=len(target), source_length=len(fn[1]),
                       source_sha=sha(fn[1]), target_sha=sha(target))
            if d == KEY:
                assert "13serialize_key" in key and (len(fn[1]), len(target)) == (1046, 520)
            else:
                if d == CHAIN:
                    assert child is selected[d][0] and fn == selected[d][1]
                else:
                    assert d == RESERVE and "do_reserve_and_handle" in key
                row["raw_unequal"], _ = support["compare"](fn[1], target, fn[2])
                row["field_offsets"] = [f[0] for f in fn[2]]
            calls[d] = row
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            if d in GOT:
                tag, dest = GOT[d]
                assert k == 9 and i.mnemonic == "call" and tag in key
                if dest is None:
                    assert support["imported"](".rela.dyn", 6, d, "memcpy")
                else:
                    assert t.rel[d] == dest and dest in t.fde
                calls[d] = dict(symbol=tag, resolved=dest)
            else:
                assert k == 2 and i.mnemonic == "lea"
                data[d] = data_ref(t, objects, o, s, d)
        rels.append(dict(offset=x, kind=k, width=4, addend=add, target=d, symbol=key))
    assert len(symbols) == len(set(EDGES[a]))
    for wrong in (body[:-1], t.read(a+1, len(body)), bytes([body[0]^1])+body[1:]):
        assert not frames["matches"](wrong, raw, rels)
    for r in rels:
        assert not frames["matches"](body, raw, [x for x in rels if x != r])
    print(f"{a:#x}..{t.fde[a]:#x} raw={len(body)-len(diff)}/{len(body)} "
          f"fields={len(fields)} unmasked={len(body)-len(mask)} unequal=0 CFI={len(frame['cfi'])//2}")
    return dict(start=a, end=t.fde[a], symbol=name, target_sha=sha(raw), raw_target=raw.hex(),
                source_body_sha256=sha(body), raw_unequal=diff, relocations=rels,
                unwind=frame, data=data, calls=calls)


def corruption_checks(t, md, objects, selected, row):
    a = row["start"]
    points = {a + x["offset"] for x in row["relocations"]}
    points.update([a, t.fde[a]-1, int(row["unwind"]["fde"], 16)+12, RESERVE])
    points.add(int(row["unwind"]["cie"], 16)+9)
    for d, value in row["data"].items():
        points.update([d, d+len(bytes.fromhex(value["raw"]))-1])
        if d in LOC:
            points.add(value["pointer"])
    original = t.read
    for address in sorted(points):
        def changed(at, n):
            b = bytearray(original(at, n))
            if at <= address < at+n:
                b[address-at] ^= 1
            return bytes(b)
        t.read = changed
        try:
            measure(t, md, objects, selected, a)
        except (AssertionError, ValueError):
            pass
        else:
            raise AssertionError(f"accepted mutation at {address:#x}")
        finally:
            t.read = original
    print(f"{a:#x} rejected {len(points)} independent in-memory target mutations")


def census(folder):
    t = elf.Target()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    objects, selected = load(folder)
    sites = []
    for caller, site, dest in [(0x4658b00, 0x4658b4a, 0x44daad0),
                               (0x44daad0, 0x44dabda, CHAIN), (ENTRY, 0x466e145, CHAIN)]:
        ins = {i.address: i for i in md.disasm(t.read(caller, t.fde[caller]-caller), caller)}
        assert ins[site].bytes[0] == 0xe8 and ins[site].operands[0].imm == dest
        if caller == 0x44daad0:
            key = ins[0x44dab87]
            assert key.address+key.size+key.disp == 0x7d067d
            assert t.read(0x7d067d, 20) == b"destination_chain_id"
            assert ins[0x44dab91].operands[1].imm == 20
            assert ins[0x44daba5].op_str == "rdi, [rbx + 0x50]"
        sites.append(dict(owner=caller, site=site, dest=dest, raw=ins[site].bytes.hex()))
    row = measure(t, md, objects, selected, CHAIN)
    row["source_offset"] = 0
    control = measure(t, md, objects, selected, ENTRY)
    for r in [row, control]:
        corruption_checks(t, md, objects, selected, r)
    control["object_hex"] = selected[ENTRY][1][1].hex()
    _, negative = load(folder/"direct")
    _, wrong, fields, _, _ = negative[CHAIN][1]
    mask = {p for x, *_ in fields for p in range(x, x+4)}
    raw = bytes.fromhex(row["raw_target"])
    changes = [i for i, (x, y) in enumerate(zip(wrong, raw, strict=True)) if i not in mask and x != y]
    assert changes == [11, 12, 13, 15]
    print("Direct u32 rejected at", changes)
    print("Rejected truncation, shifted start, opcode change and each omitted field")
    return selected[CHAIN][1][1], dict(target_sha256=elf.SHA, sites=sites, records=[row],
                                       control=control, direct_u32=dict(raw=wrong.hex(), unequal=changes))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, report = census(args.folder)
    for filename, content in [("bodies.bin", code), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE/filename
        if args.write:
            path.write_bytes(content)
        assert path.read_bytes() == content
        print(filename, sha(content))
