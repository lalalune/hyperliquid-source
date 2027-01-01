"""Bind the #115 core FnOnce shims for HTTP pool rehash cleanup."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-http-rehash-drop-"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

import capstone

# parent, address-taking instruction, landing pad call, tuple destructor, stride
SITES = {
    0x154d210: (0x1557920, 0x1557ce5, 0x155802e, 0x154f130, 80),
    0x154d270: (0x1558b60, 0x1558f25, 0x1559256, 0x154f000, 72),
}
KEY = "http..uri..scheme..Scheme$C$http..uri..authority..Authority"
VEC = {80: "alloc..collections..vec_deque..VecDeque", 72: "alloc..vec..Vec"}
GUARD = 0x154eee0


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rel(a, b):
    if len(b) < 4:
        raise ValueError("relocation too short")
    return a + len(b) + struct.unpack("<i", b[-4:])[0]


def observe(path):
    data = path.read_bytes()
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        tab = elf.get_section_by_name(".symtab")
        out = {}
        for s in tab.iter_symbols():
            if not s.name.startswith("_ZN4core3ops8function6FnOnce9call_once17h"):
                continue
            idx = s["st_shndx"]
            sec = elf.get_section(idx)
            code = sec.data()
            require(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0
                    and len(code) == s["st_size"] == 5 and code[0] == 0xe9, "extent")
            r, = elf.get_section_by_name(".rela"+sec.name).iter_relocations()
            require((r["r_offset"], r["r_addend"], r["r_info_type"]) == (1, -4, 4), "jump")
            target = tab.get_symbol(r["r_info_sym"])
            sym = elf.get_section(target["st_shndx"]).name
            require(KEY in sym and "drop_in_place" in sym and target["st_value"] == 0, "drop")
            stride, = [n for n, name in VEC.items() if name+"$LT$alloc..string..String" in sym]
            refs = []
            for section in elf.iter_sections():
                if not section.name.startswith(".rela.text.") or "reserve_rehash17h" not in section.name:
                    continue
                for ref in section.iter_relocations():
                    ptr = tab.get_symbol(ref["r_info_sym"])
                    if ptr["st_shndx"] != idx:
                        continue
                    off = ref["r_offset"]
                    require((ref["r_info_type"], ref["r_addend"], ptr["st_value"]) == (2,-4,0), "pc32")
                    caller = elf.get_section(section["sh_info"]).data()
                    snippet = caller[off-3:off+15]
                    require(snippet == bytes.fromhex("4c8d0500000000488d742410b9")
                            + struct.pack("<I", stride) + b"\xe8", "argument pair")
                    call, = [x for x in section.iter_relocations() if x["r_offset"] == off+15]
                    name = elf.get_section(tab.get_symbol(call["r_info_sym"])["st_shndx"]).name
                    require("rehash_in_place" in name and call["r_info_type"] == 4, "rehash")
                    refs.append(dict(parent=section.name, offset=off, snippet=snippet.hex(), rehash=name))
            ref, = refs
            require(stride not in out, "unique")
            out[stride] = (code, s.name, sym, ref, unwind.Object(data).frame(idx, 0))
        guard, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "ScopeGuard" in s.name
                  and "rehash_in_place" in s.name]
        require(elf.get_section_by_name(".rela"+guard.name) is None, "guard relocations")
        out_guard = guard.data()
    require(out.keys() == VEC.keys(), "both")
    return out, out_guard


def helper(t, a, stride):
    shard = "01" if stride == 80 else "02"
    path = ROOT / f"research/byte-windows/dep-rust-core-{shard}.json"
    w, = [w for w in json.loads(path.read_bytes())["windows"] if w["start"] == a]
    old = w["prior_candidate"]
    row = json.loads((ROOT/old["evidence"]).read_bytes())["records"][old["relocations"]["pointer"][1]]
    symbol = row.get("symbol", row.get("source_symbol"))
    require(KEY in symbol and VEC[stride]+"$LT$" in symbol and "PoolClient" in symbol, "tuple")
    src = old["source"]
    size = t.fde[a]-a
    code = (ROOT/src["path"]).read_bytes()[src["offset"]:][:size]
    raw = t.read(a, size)
    m = compare(code, raw, row["relocations"])
    require(a == row["start"] and t.fde[a] == row["end"] == w["end"]
            and sha(code) == src["body_sha256"] and sha(raw) == w["target_body_sha256"]
            and m["relocation_qualified"], "helper")
    return dict(start=a, end=t.fde[a], symbol=symbol, original_evidence=old["evidence"],
                source_sha256=sha(code), target_sha256=sha(raw), comparison=m)


def check(t, image, obj, entry, offset):
    parent, lea, pad, drop, n = SITES[entry]
    code, name, sym, ref, frame = obj[n]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {i.address: i for i in md.disasm(t.read(parent, t.fde[parent]-parent), parent)}
    addr = ops[lea].bytes
    require(addr[:3].hex() == "488d05" and rel(lea, addr) == entry, "address")
    setup = t.read(lea+7, 19)
    require(setup == bytes.fromhex("488944242848c7442430") + struct.pack("<I", n)
            + bytes.fromhex("48895c2420"), "callback and stride")
    require(ops[pad-5].bytes.hex() == "488d7c2420" and ops[pad].mnemonic == "call"
            and rel(pad, ops[pad].bytes) == GUARD, "guard argument")
    guard = t.read(GUARD, t.fde[GUARD]-GUARD)
    instr = {i.address:i for i in md.disasm(guard, GUARD)}
    require(instr[0x154eeee].bytes.hex() == "4c8b7708" and instr[0x154ef01].bytes.hex() == "4c8b6710"
            and instr[0x154ef56].bytes.hex() == "41ffd6", "guard consumes callback")
    raw = t.read(entry, 5)
    fields = [dict(offset=1, width=4, kind=4, addend=-4)]
    m = compare(code, raw, fields)
    require(t.fde[entry] == entry+5 and rel(entry, raw) == drop and m["relocation_qualified"], "tail")
    require(not any(r == (8,0,entry) for r in t.rela.values()), "no relative slot")
    target = image.frame(entry)
    require(unwind.cause(frame, target) == "equal" and target["lsda"] is None
            and unwind.cause(dict(frame, range=4), target) == "range", "frame")
    for i in range(5):
        trial = bytearray(raw)
        trial[i] ^= 1
        passed = compare(code, trial, fields)["relocation_qualified"]
        require(not passed if i == 0 else passed and rel(entry, trial) != drop, "mutation")
    other, = [a for a in SITES if a != entry]
    sibling = t.read(other, 5)
    require(compare(code, sibling, fields)["relocation_qualified"] and rel(other, sibling) != drop
            and SITES[other][-1] != n, "sibling")
    return dict(start=entry, end=entry+5, target_body_sha256=sha(raw), target_hex=raw.hex(),
                source_symbol=name, source_offset=offset, source_body_sha256=sha(code), comparison=m,
                relocations=fields, source_drop=sym, source_ref=ref, stride=n,
                caller=parent, caller_end=t.fde[parent], lea=lea, setup=(addr+setup).hex(),
                cleanup=pad, cleanup_hex=t.read(pad-5, 10).hex(), guard=GUARD, guard_sha256=sha(guard),
                destination=helper(t, drop, n), cie=target["cie"].hex(), cfa=target["cfa"].hex(),
                object_cfa=frame["cfa"].hex())


def build_delta(records, bodies_sha, census_sha):
    windows = []
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    for i, (entry, r) in enumerate(zip(SITES, records, strict=True)):
        require(r["start"] == entry and r["comparison"]["relocation_qualified"], "record")
        w = dict(id=WINDOW_PREFIX+f"{entry:x}", target="node115", component="foundation",
             dependency="rust-core", source_kind="sysroot-crate rebuild",
             label=f"core FnOnce HTTP pool rehash cleanup, stride {r['stride']} ({entry:#x})",
             boundary_basis="Entire .text FDE, STT_FUNC, CFI, rehash and tail relocations",
             start=entry, end=entry+5, target_body_sha256=r["target_body_sha256"], evidence=ev,
             source=dict(path=src, encoding="binary", offset=r["source_offset"], length=5, body_sha256=r["source_body_sha256"]),
             relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "independent builds")
    t = Target()
    obj = observe(args.first)
    require(obj == observe(args.second), "build disagreement")
    obj, guard = obj
    raw = t.read(GUARD, t.fde[GUARD]-GUARD)
    require(len(guard) == len(raw) == 182 and guard != raw, "unmatched guard")
    print("guard", sha(guard), "diffs", [i for i,(a,b) in enumerate(zip(raw, guard)) if a!=b])
    body = b"".join(obj[v[-1]][0] for v in SITES.values())
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    records = [check(t, image, obj, a, 5*i) for i,a in enumerate(SITES)]
    doc = dict(target_sha256=SHA, records=records)
    print("node115", SHA, "two builds identical")
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
    for r in records:
        print(hex(r["start"]), body[r["source_offset"]:][:5].hex(), r["target_hex"], r["comparison"])
        print("lea", hex(r["lea"]), "stride", r["stride"], "tail", hex(r["destination"]["start"]),
              "prior helper raw", r["destination"]["comparison"]["raw_equal_bytes"])
