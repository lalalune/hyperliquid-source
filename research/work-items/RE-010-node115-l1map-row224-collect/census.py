"""RE-010 #3919. Compare two L1Map::from_iter instances over 224-byte rows with rebuilt Rust.

Run from the repository root: python3 research/work-items/RE-010-node115-l1map-row224-collect/census.py [--write]
"""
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

RESUME, CLEANUP_SLOT, DRIFT_A, DRIFT_B = 0x63f0a50, 0x64df4c0, 0x64e8018, 0x64e8060
SLOTS = {CLEANUP_SLOT: 0x1680cab}
PLANS = {
    0x2cfcad0: [0x23562a0, 0x2319400, 0x23ac770, 0x24d0c60, 0x26c8a00, DRIFT_A, 0x2de5730, RESUME,
                CLEANUP_SLOT, 0x2de0120, RESUME],
    0x2cfd920: [0x236a780, 0x2319400, 0x23a26f0, 0x24d0c60, 0x26c8a00, DRIFT_B, 0x2de56d0, RESUME,
                CLEANUP_SLOT, 0x2de0120, RESUME],
}
CALLERS = {0x2cfcad0: (0x2399cf0, 0x2399db4), 0x2cfd920: (0x2399bb0, 0x2399c74)}
SIZE = 346
NAMES = ["SpecFromIter", "dedup_by", "BTreeMap", "shrink_to", "insertion_sort_shift_left",
         "driftsort_main", "drop_in_place", "_Unwind_Resume", "panic_in_cleanup", "drop_in_place", "_Unwind_Resume"]
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "--crate-name=p", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Crelocation-model=pic",
         "-Cllvm-args=-import-instr-limit=50", "probe.rs", "--crate-type=rlib"]


def build(src):
    work = Path("work")
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_text(src, encoding="utf-8")
        subprocess.run(FLAGS, cwd=root, check=True)
        subprocess.run(["ar", "x", "libp.rlib"], cwd=root, check=True)
        funcs = {}
        for f in sorted(root.glob("p.*.rcgu.o")):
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
    rel = obj.get_section_by_name(".rela" + sec.name)
    rows = []
    for r in rel.iter_relocations() if rel else []:
        sym = tab.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        p = r["r_offset"]
        check(r["r_addend"] == -4 and sec.data()[p:p+4] == bytes(4), "RELA")
        rows.append(dict(offset=p, width=4, kind=r["r_info_type"], addend=-4, symbol=name))
    return rows


def root_fn(funcs):
    entry, = funcs["project"]
    field, = fields(entry)
    check("L1Map" in field["symbol"] and "from_iter" in field["symbol"], "root")
    name = field["symbol"].removeprefix(".text.")
    match, = [x for x in funcs[name] if x[0] is entry[0] or not field["symbol"].startswith(".text.")]
    return match


def place(raw, start, size, rows, dests):
    check(len(raw) == size, "extent")
    data = bytearray(raw)
    for r, dst in zip(rows, dests, strict=True):
        p = r["offset"]
        check(data[p:p+4] == bytes(4), "field")
        struct.pack_into("<i", data, p, dst + r["addend"] - start - p)
    return bytes(data)


def cfi(node, frame, fn):
    obj, syms, sym, _ = fn
    cie, fde, lsda = unwind(obj, sym, syms)
    tc, tf = (record(node.read(frame[k], 128), 0) for k in ("cie", "fde"))
    check(frame["fde"] + 8 + struct.unpack_from("<i", tf, 8)[0] == frame["start"] and
          frame["fde"] + 4 - struct.unpack_from("<I", tf, 4)[0] == frame["cie"], "FDE links")
    check(cie[19:23] == fde[17:21] == bytes(4), "personality and LSDA inputs")
    check(cie[:19] + cie[23:] == tc[:19] + tc[23:], "personality CIE")
    slot = frame["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
    check(slot == 0x64efa28 and node.relative(slot) == 0x5cad7b0, "personality")
    check(frame["fde"] + 17 + struct.unpack_from("<i", tf, 17)[0] == frame["lsda"] and
          node.read(frame["lsda"], len(lsda)) == lsda, "LSDA")
    check(fde[12:17] == tf[12:17] and fde[21:len(tf)] == tf[21:] and
          fde[len(tf):] in (b"", bytes(4)), "CFI instructions")
    return dict(cie=cie.hex(), fde=fde.hex(), target_cie=tc.hex(), target_fde=tf.hex(),
                lsda=lsda.hex(), extra_nops=len(fde) - len(tf))


def compare(node, frames, start, fn):
    raw = fn[3].data()
    frame = frames[start]
    size = frame["end"] - start
    check(size == SIZE, "FDE size")
    target = node.read(start, size)
    rows = fields(fn)
    plan = PLANS[start]
    for r, dst, name in zip(rows, plan, NAMES, strict=True):
        indirect = dst in SLOTS or dst in (DRIFT_A, DRIFT_B)
        p = r["offset"]
        check(name in r["symbol"] and r["kind"] == (9 if indirect else 4), "binding " + name)
        check(raw[p-2:p] == b"\xff\x15" if indirect else raw[p-1] == 0xe8, "instruction")
        r["destination"] = hex(dst)
    placed = place(raw, start, size, rows, plan)
    check(placed == target and node.read(start + 1, size) != target, hex(start))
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
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"] + 4 for r in rows),
                  "wrong rejection")
        else:
            check(linked != target, "mutation")
    return dict(**frame, source_offset=0, symbol=fn[2].name, placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
                relocations=rows, unwind=cfi(node, frame, fn))


def main():
    node = Node()
    check(sha(node.data) == NODE, "node 115")
    frames = {r["start"]: r for r in eh_frame_records(node.data)[1]}
    check(node.relative(CLEANUP_SLOT) == SLOTS[CLEANUP_SLOT], "GOT")
    drift = {hex(s): hex(node.relative(s)) for s in (DRIFT_A, DRIFT_B)}
    for start, (parent, site) in CALLERS.items():
        check(parent < site < frames[parent]["end"] - 4 and
              node.read(site, 5) == b"\xe8" + struct.pack("<i", start - site - 5), "caller")
    src = (HERE / "probe.rs").read_text(encoding="utf-8")
    funcs = build(src)
    root = root_fn(funcs)
    body = root[3].data()
    rows = [compare(node, frames, s, root) for s in sorted(PLANS)]
    again = root_fn(build(src))[3].data()
    check(again == body, "two builds")
    row208 = src.replace("pub tail: [u64; 13]", "pub tail: [u64; 11]")
    other = root_fn(build(row208))[3].data()
    check(other != body and len(other) == SIZE, "208-byte control")
    doc = dict(target_sha256=NODE, source_sha256=sha(src.encode()), flags=FLAGS, records=rows,
               drift_slots=drift, control_208_differs=[i for i, (x, y) in enumerate(zip(body, other)) if x != y])
    for path, buf in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / path).write_bytes(buf)
        check((HERE / path).read_bytes() == buf, path)
    print("Linux #115", NODE)
    for r in rows:
        print(hex(r["start"]), "raw", r["raw_equal"], "placed", r["end"] - r["start"], "of", SIZE,
              "fields", len(r["relocations"]), "LSDA", len(r["unwind"]["lsda"]) // 2,
              "extra CFI nops", r["unwind"]["extra_nops"])
    print("Two builds equal; 208-byte row control differs at", doc["control_208_differs"])
    print("Driftsort GOT slots", drift)


if __name__ == "__main__":
    main()
