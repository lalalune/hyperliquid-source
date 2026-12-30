"""RE-008 #3928. Compare the 208-byte row constructor, following its actual symbols."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
sys.path[:0] = [str(ITEMS / "RE-008-staking-jail-weights-3d6f520"),
                str(ITEMS / "RE-008-node115-staking-identity-batch-1")]
from census import NODE, check, sha, record, eh_frame_records, unwind
from verify import Node

MAP, END, TWIN = 0x3bcbc80, 0x3bcbdda, 0x3bcb1f0
DEDUP, SHORT, RING, VECTOR = 0x3d9a9c0, 0x43722b0, 0x3cf9d80, 0x3cf4040
COLLECT, DRIFT = 0x3dd2890, 0x36e1df0
RESUME, FREE, COPY = 0x63f0a50, 0x64df4a0, 0x64df508
SLOTS = {0x64e7fe8: DRIFT, 0x64e8028: 0x36e3560, FREE: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
PLANS = {
    MAP: [COLLECT, DEDUP, 0x387f690, 0x4564d10, SHORT, 0x64e7fe8, RING, RESUME,
          0x64df4c0, VECTOR, RESUME],
    TWIN: [0x3db5f20, DEDUP, 0x3881260, 0x4564d10, SHORT, 0x64e8028, 0x3cf9d20,
           RESUME, 0x64df4c0, VECTOR, RESUME],
    DEDUP: [FREE, FREE, COPY, FREE, FREE],
    SHORT: [COPY],
    RING: [0x458b600, FREE, FREE, RESUME],
    VECTOR: [FREE, FREE],
}
NAMES = ["SpecFromIter", "dedup_by", "BTreeMap", "shrink_to", "insertion_sort_shift_left",
         "driftsort_main", "VecDeque", "_Unwind_Resume", "panic_in_cleanup", "vec..Vec", "_Unwind_Resume"]
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "--crate-name=p", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Crelocation-model=pic",
         "-Cllvm-args=-import-instr-limit=50", "probe.rs"]
RLIB = ["--crate-type=rlib"]
THIN = ["--crate-type=cdylib", "-Clto=thin", "-Csave-temps", "-Clinker=true",
        "-Cllvm-args=-threads=2", "-o", "lib.so"]
WINDOW_PREFIX = "node115-orderbook-row208-3bcbc80"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["start"] == MAP and r["end"] == END and r["source_body_sha256"] == bodies_sha
          and r["placed_sha256"] == r["target_sha256"] and len(r["relocations"]) == 11, "row")
    doc, body = [str(ITEMS / HERE.name / f) for f in ("census.json", "bodies.bin")]
    w = dict(id=WINDOW_PREFIX, component="orderbook", target="node115", start=MAP, end=END,
             label="L1Map from filtered 208-byte rows, inventory residual (0x3bcbc80)",
             target_body_sha256=r["target_sha256"], evidence=doc,
             source_kind="Rust 1.95.0 rlib, layout-equivalent projection",
             source=dict(path=body, offset=0, encoding="binary", length=346, body_sha256=bodies_sha),
             boundary_basis="Full node FDE, rustc STT_FUNC, CFI and LSDA, call from 0x38775b2",
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def build(src, flags=RLIB):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_text(src, encoding="utf-8")
        subprocess.run(FLAGS + flags, cwd=root, check=True)
        if flags == RLIB:
            subprocess.run(["ar", "x", "libp.rlib"], cwd=root, check=True)
        funcs = {}
        for f in sorted(root.glob("p.*.rcgu.o" if flags == RLIB else "lib.p.*.rcgu.o")):
            obj = ELFFile(io.BytesIO(f.read_bytes()))
            tab = obj.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                    sec = obj.get_section(sym["st_shndx"])
                    check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                    funcs.setdefault(sym.name, []).append((obj, tab, sym, sec))
    return funcs


def fields(fn):
    obj, tab, _, sec = fn
    rel = obj.get_section_by_name(".rela"+sec.name)
    rows = []
    for r in rel.iter_relocations() if rel else []:
        sym = tab.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        p = r["r_offset"]
        check(r["r_addend"] == -4 and sec.data()[p:p+4] == bytes(4), "RELA")
        rows.append(dict(offset=p, width=4, kind=r["r_info_type"], addend=-4, symbol=name))
    return rows


def follow(funcs, fn, field):
    local = field["symbol"].startswith(".text.")
    matches = funcs[field["symbol"].removeprefix(".text.")]
    match, = [x for x in matches if not local or x[0] is fn[0]]
    return match


def root_fn(funcs):
    entry, = funcs["project"]
    field, = fields(entry)
    check("L1Map" in field["symbol"] and "from_iter" in field["symbol"], "root")
    return follow(funcs, entry, field)


def place(raw, start, size, rows, dests):
    check(len(raw) == size, "extent")
    data = bytearray(raw)
    for r, dst in zip(rows, dests, strict=True):
        p = r["offset"]
        check(data[p:p+4] == bytes(4), "field")
        struct.pack_into("<i", data, p, dst+r["addend"]-start-p)
    return bytes(data)


def cfi(node, frame, fn):
    obj, syms, sym, _ = fn
    cie, fde, lsda = unwind(obj, sym, syms)
    tc, tf = (record(node.read(frame[k], 128), 0) for k in ("cie", "fde"))
    check(frame["fde"]+8+struct.unpack_from("<i", tf, 8)[0] == frame["start"] and
          frame["fde"]+4-struct.unpack_from("<I", tf, 4)[0] == frame["cie"], "FDE links")
    offset = 17
    if lsda:
        check(cie[19:23] == fde[17:21] == bytes(4), "personality and LSDA inputs")
        check(cie[:19]+cie[23:] == tc[:19]+tc[23:], "personality CIE")
        slot = frame["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
        check(slot == 0x64efa28 and node.relative(slot) == 0x5cad7b0, "personality")
        check(frame["fde"]+17+struct.unpack_from("<i", tf, 17)[0] == frame["lsda"] and
              node.read(frame["lsda"], len(lsda)) == lsda, "LSDA")
        offset = 21
    else:
        check(cie == tc and frame["lsda"] is None, "plain CIE")
    check(fde[12:17] == tf[12:17] and fde[offset:len(tf)] == tf[offset:] and
          fde[len(tf):] in (b"", bytes(4)), "CFI instructions")
    return dict(cie=cie.hex(), fde=fde.hex(), target_cie=tc.hex(), target_fde=tf.hex(),
                lsda=lsda.hex(), extra_nops=len(fde)-len(tf))


def compare(node, frames, start, fn):
    raw = fn[3].data()
    frame = frames[start]
    size = frame["end"] - start
    target = node.read(start, size)
    rows = fields(fn)
    plan = PLANS[start]
    names = NAMES if start in (MAP, TWIN) else [
        {FREE: "_rjem_sdallocx", COPY: "memcpy", RESUME: "_Unwind_Resume",
         0x458b600: "VecDeque"}[v] for v in plan]
    for r, dst, name in zip(rows, plan, names, strict=True):
        indirect = dst in SLOTS or dst == COPY
        p = r["offset"]
        check(name in r["symbol"] and r["kind"] == (9 if indirect else 4), "binding")
        if indirect:
            op = {(DEDUP, COPY): "488b2d", (SHORT, COPY): "488b2d",
                  (VECTOR, 32): "4c8b2d", (VECTOR, 145): "ff25", (RING, 42): "ff25"}
            expected = bytes.fromhex(op.get((start, dst), op.get((start, p), "ff15")))
            check(raw[p-len(expected):p] == expected, "GOT instruction")
        else:
            check(raw[p-1] == 0xe8, "direct call")
        r["destination"] = hex(dst)
    placed = place(raw, start, size, rows, plan)
    check(placed == target and node.read(start+1, size) != target, hex(start))
    for i in range(len(plan)):
        wrong = plan.copy()
        wrong[i] += 1
        check(place(raw, start, size, rows, wrong) != target, "shifted edge")
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            linked = place(bad, start, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in rows),
                  "wrong rejection")
        else:
            check(linked != target, "mutation")
    try:
        place(raw[:-1], start, size, rows, plan)
    except ValueError as exc:
        check(str(exc) == "extent", "truncation rejection")
    else:
        raise ValueError("short body accepted")
    return dict(**frame, source_offset=0, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
                relocations=rows, unwind=cfi(node, frame, fn))


def gaps(node, frames, start, fn):
    data = fn[3].data()
    refs = fields(fn)
    target = node.read(start, frames[start]["end"]-start)
    diffs = None
    if len(data) == len(target):
        diffs = [i for i, (x, y) in enumerate(zip(data, target, strict=True)) if x != y and
                 not any(r["offset"] <= i < r["offset"]+4 for r in refs)]
        check(diffs, "unexpected full match")
    return dict(frame=frames[start], raw=data.hex(), target=target.hex(), symbol=fn[2].name,
                relocations=refs, non_field_differences=diffs)


def run(node, frames, funcs):
    root = root_fn(funcs)
    result = compare(node, frames, MAP, root)
    twin = compare(node, frames, TWIN, root)
    helpers, misses = {}, {}
    for r, dst in zip(result["relocations"], PLANS[MAP], strict=True):
        if dst in (RESUME, 0x64df4c0):
            continue
        fn = follow(funcs, root, r)
        if dst == 0x64e7fe8:
            dst = DRIFT
        if dst in PLANS:
            helpers[hex(dst)] = compare(node, frames, dst, fn)
        else:
            misses[hex(dst)] = gaps(node, frames, dst, fn)
    return result, twin, helpers, misses


def tests(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        s = src[:src.index("use std::alloc")] + "use std::collections::{BTreeMap, VecDeque};\n"
        s += src[src.index("pub enum L1Map"):] + (HERE/"bounds.rs").read_text(encoding="utf-8")
        (Path(tmp)/"test.rs").write_text(s, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", "-O", "-Coverflow-checks=yes",
                        "test.rs", "-o", "bounds"], cwd=tmp, check=True)
        check("2 passed; 0 failed" in subprocess.check_output(["./bounds"], cwd=tmp, text=True),
              "boundary tests")


def main():
    node = Node()
    check(sha(node.data) == NODE, "node 115")
    frames = {r["start"]: r for r in eh_frame_records(node.data)[1]}
    check(frames[MAP]["end"] == END, "FDE")
    for pos, target in SLOTS.items():
        check(node.relative(pos) == target, "GOT")
    elf = ELFFile(io.BytesIO(node.data))
    copy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == COPY]
    check(copy["r_info_type"] == 6 and
          elf.get_section_by_name(".dynsym").get_symbol(copy["r_info_sym"]).name == "memcpy", "copy")
    for parent, site, dst in [(0x38774d0, 0x38775b2, MAP), (0x3877640, 0x3877722, TWIN)]:
        check(parent < site < frames[parent]["end"]-4 and
              node.read(site, 5) == b"\xe8"+struct.pack("<i", dst-site-5), "caller")
    src = (HERE/"probe.rs").read_text(encoding="utf-8")
    tests(src)
    result = run(node, frames, build(src))
    check(result == run(node, frames, build(src)), "two builds")
    row, twin, helpers, misses = result
    data = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    peers = {}
    for pos, fr in frames.items():
        if fr["end"]-pos != len(data):
            continue
        code = node.read(pos, len(data))
        if all(x == y or i in mask for i, (x,y) in enumerate(zip(data, code, strict=True))):
            peers[hex(pos)] = [hex(pos+p+4+struct.unpack_from("<i", code, p)[0])
                               for p in [r["offset"] for r in row["relocations"]]]
    check([k for k, plan in peers.items() if plan == list(map(hex, PLANS[MAP]))] == [hex(MAP)],
          "unique edge set")
    variants = {}
    for key, text in [
        ("threshold", src.replace("sorted.len() > 64", "sorted.len() >= 64")),
        ("no_move", src.replace("let sorted = vec;", "").replace("sorted", "vec")),
        ("first", src.replace("std::mem::swap(a, b);", "")),
    ]:
        funcs = build(text)
        fn = root_fn(funcs)
        helper = follow(funcs, fn, fields(fn)[1])
        variants[key] = dict(root=fn[3].data().hex(), dedup=helper[3].data().hex())
        check((fn[3].data() == data) == (key == "first"), "caller control")
        check((helper[3].data().hex() == helpers[hex(DEDUP)]["raw"]) == (key != "first"),
              "dedup control")
    thin = build(src, THIN)
    fn = root_fn(thin)
    alt = gaps(node, frames, COLLECT, follow(thin, fn, fields(fn)[0]))
    check(len(alt["non_field_differences"]) == 10, "ThinLTO drift")
    doc = dict(target_sha256=NODE, source_sha256=sha(src.encode()), flags=FLAGS, rlib=RLIB, thin=THIN,
               records=[row], peer=twin, masked_hits=peers, helpers=helpers, gaps=misses,
               controls=variants, thin_collector=alt, slots={hex(k):hex(v) for k,v in SLOTS.items()})
    for path, buf in [("bodies.bin", data), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/path).write_bytes(buf)
        check((HERE/path).read_bytes() == buf, path)
    print("Linux #115", NODE)
    print("Two rlibs, two Rust boundary tests, byte, destination and extent controls passed.")
    for r in [row, twin, *helpers.values()]:
        print(hex(r["start"]), "raw", r["raw_equal"], "placed", r["end"]-r["start"], "fields",
              len(r["relocations"]), "LSDA", len(r["unwind"]["lsda"])//2, "extra CFI nops",
              r["unwind"]["extra_nops"])
    print("Masked hits", sorted(peers), "one registered", hex(MAP))
    for k, r in misses.items():
        print(k, "unmatched", len(r["raw"])//2, "vs", len(r["target"])//2)
    print("ThinLTO collector differences", alt["non_field_differences"])
    for k, c in variants.items():
        print(k, "root", len(c["root"])//2, "dedup", len(c["dedup"])//2)


if __name__ == "__main__":
    main()
