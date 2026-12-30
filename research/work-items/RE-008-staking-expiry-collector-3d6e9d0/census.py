"""Compare the complete pending-vote expiry collector against node #115."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
LIB = ITEMS / "RE-008-staking-row208-3bcbc80/census.py"
PROBE = ITEMS / "RE-008-staking-vote-expiry-4230410/probe.rs"
ALLOC = ITEMS / "RE-008-staking-pending-step-3d6b810/allocator.rs"
Z = runpy.run_path(str(LIB))
Z["FLAGS"][6] = "-Ccodegen-units=4"
Z["FLAGS"][8] = "-Cllvm-args=-import-instr-limit=100"
check, sha, fields, follow = (Z[k] for k in ("check", "sha", "fields", "follow"))
START, END = 0x3d6e9d0, 0x3d6edcd
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
PLAN = [
    ("step", 0x37c6bf0), ("call_mut", 0x4230410), ("_rjem_malloc", 0x64df480),
    ("step", 0x37c6bf0), ("btree6search", 0x35bd510), ("binary_search_by", 0x45514d0),
    ("values", 0x3c6d3d0), ("values", 0x3c6d260), ("try_fold", 0x3d3bb60),
    ("do_reserve_and_handle", 0x43bd910), ("handle_error", 0x64df498),
    ("_rjem_sdallocx", 0x64df4a0), ("_Unwind_Resume", 0x63f0a50)]
WINDOW_PREFIX = "node115-staking-expiry-collector-3d6e9d0"


def source():
    text = PROBE.read_text(encoding="utf-8")
    start = text.index("#[global_allocator]")
    end = text.index("use std::collections")
    text = text[:start] + f'#[path="{ALLOC.resolve()}"] mod allocator;\n' + text[end:]
    return text + (HERE / "users.rs").read_text(encoding="utf-8")


def build(src):
    fs = Z["build"](src, Z["THIN"])
    root, = fs["expired"]
    edge, = fields(root)
    check("SpecFromIterNested" in edge["symbol"], "collector")
    return fs, follow(fs, root, edge)


def tree(node, frame, fn):
    obj, tab, sym, sec = fn
    refs = fields(fn)
    slots = [0x646ebd8, 0x64df830, 0x646aa60, 0x64df830]
    raw = sec.data()
    start = frame["start"]
    placed = Z["place"](raw, start, frame["end"]-start, refs, slots)
    check(node.relative(0x64df830) == 0x1680c10 and
          node.read(start, len(raw)) == placed, "tree placement")
    file = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
    check(node.read(0x43a956, len(file)) == file, "sysroot path")
    for i, (ref, slot) in enumerate(zip(refs, slots, strict=True)):
        ref["destination"] = hex(slot)
        if i % 2:
            check("unwrap_failed" in ref["symbol"] and ref["kind"] == 9, "unwrap")
            continue
        check(ref["kind"] == 2 and node.relative(slot) == 0x43a956, "Location")
        loc, = tab.get_symbol_by_name(ref["symbol"])
        section = obj.get_section(loc["st_shndx"])
        line, col = [(534, 47), (161, 36)][i//2]
        record = struct.pack("<QQII", 0, len(file), line, col)
        check(loc["st_value"] == 0 and section.data() == node.read(slot, 24) == record, "coordinates")
        rel, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        src = tab.get_symbol(rel["r_info_sym"])
        data = obj.get_section(src["st_shndx"]).data()
        off = src["st_value"] + rel["r_addend"]
        check(rel["r_offset"] == 0 and rel["r_info_type"] == 1 and
              data[off:off+len(file)] == file, "path relocation")
    return dict(frame=frame, symbol=sym.name, raw=raw.hex(), placed=placed.hex(),
                refs=refs, file=file.decode(), cfi=Z["cfi"](node, frame, fn))


def compare(node, frames):
    fs, fn = build(source())
    raw = fn[3].data()
    refs = fields(fn)
    frame = frames[START]
    check(frame["end"] == END and len(raw) == END - START, "bounds")
    native = node.read(START, len(raw))
    for r, (name, dst) in zip(refs, PLAN, strict=True):
        got = dst in SLOTS
        op = bytes.fromhex("ff15" if got else "e8")
        i = r["offset"]
        check(name in r["symbol"] and r["kind"] == (9 if got else 4) and
              raw[i-len(op):i] == op and r["addend"] == -4, "binding")
        r["destination"] = hex(dst)
    plan = [dst for _, dst in PLAN]
    linked = Z["place"](raw, START, len(native), refs, plan)
    check(linked == native and linked != node.read(START+1, len(native)), "placement")
    for i in range(len(refs)):
        bad = plan.copy()
        bad[i] += 1
        check(Z["place"](raw, START, len(native), refs, bad) != native, "edge")
    for i in range(len(raw)):
        b = bytearray(raw)
        b[i] ^= 1
        try:
            changed = Z["place"](b, START, len(native), refs, plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in refs),
                  "unexpected rejection")
        else:
            check(changed != native, "mutation")
    exact, gaps = {}, {}
    for i in (0, 1, 4, 5, 6, 7, 8, 9):
        f = follow(fs, fn, refs[i])
        dst = plan[i]
        if i in (4, 5, 6, 7):
            data = f[3].data()
            check(not fields(f) and len(data) == frames[dst]["end"]-dst
                  and data == node.read(dst, len(data)), hex(dst))
            exact[hex(dst)] = dict(symbol=f[2].name, raw=data.hex(), frame=frames[dst],
                                   cfi=Z["cfi"](node, frames[dst], f))
        else:
            gaps[hex(dst)] = Z["gaps"](node, frames, dst, f)
            if i == 0:
                check(refs[0]["symbol"] == refs[3]["symbol"], "tree")
                step, = fields(f)
                iterator = tree(node, frames[dst], follow(fs, f, step))
    return dict(**frame, symbol=fn[2].name, raw=raw.hex(), placed=linked.hex(),
                source_offset=0, source_body_sha256=sha(raw), target_sha256=sha(native),
                raw_equal=sum(x == y for x, y in zip(raw, native, strict=True)),
                relocations=refs, cfi=Z["cfi"](node, frame, fn), exact=exact, iterator=iterator, gaps=gaps)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check((r["start"], r["end"]) == (START, END) and len(r["relocations"]) == 13 and
          r["source_body_sha256"] == bodies_sha and sha(bytes.fromhex(r["placed"])) == r["target_sha256"],
          "record")
    doc, body = [str(ITEMS / HERE.name / f) for f in ("census.json", "bodies.bin")]
    row = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=START, end=END,
               label="Pending vote tracker expiry key collection (0x3d6e9d0)",
               target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO, layout-equivalent staking projection",
               source=dict(path=body, offset=0, encoding="binary", length=END-START, body_sha256=bodies_sha),
               boundary_basis="Full #115 FDE and Rust STT_FUNC, call at 0x3c360f4, CFI and LSDA",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc: census_sha, body: bodies_sha})


def main():
    node = Z["Node"]()
    frames = {r["start"]: r for r in Z["eh_frame_records"](node.data)[1]}
    caller = frames[0x3c35fe0]
    edge = node.read(0x3c360f4, 5)
    check(caller["end"] >= 0x3c360f9 and edge == b"\xe8" + struct.pack("<i", START-0x3c360f9), "caller")
    for k, v in SLOTS.items():
        check(node.relative(k) == v, "slot")
    r = compare(node, frames)
    check(r == compare(node, frames), "second build")
    controls = {}
    for kind, size in [("Key", 1010), ("u8", 1015)]:
        _, fn = build(source().replace("Vec<u64>", f"Vec<{kind}>"))
        check(len(fn[3].data()) == size, "reserve control")
        controls[kind] = dict(raw=fn[3].data().hex(), refs=fields(fn))
    inputs = [PROBE, ALLOC, LIB, ITEMS / "RE-008-staking-jail-weights-3d6f520/census.py",
              ITEMS / "RE-008-node115-staking-identity-batch-1/verify.py"]
    doc = dict(node=sha(node.data), flags=Z["FLAGS"]+Z["THIN"], caller=caller, edge=edge.hex(),
               inputs={str(p): sha(p.read_bytes()) for p in inputs}, records=[r], controls=controls,
               slots={hex(k): hex(v) for k, v in SLOTS.items()})
    packet, body = HERE / "census.json", HERE / "bodies.bin"
    if sys.argv[1:] == ["--write"]:
        packet.write_text(json.dumps(doc, indent=2)+"\n", encoding="utf-8")
        body.write_bytes(bytes.fromhex(r["raw"]))
    check(json.loads(packet.read_bytes()) == doc and body.read_bytes().hex() == r["raw"], "records")
    build_delta([r], sha(body.read_bytes()), sha(packet.read_bytes()))
    print(doc["node"])
    print("0x3d6e9d0: two builds identical,", r["raw_equal"], "raw of 1021, all 13 placed, CFI and LSDA equal")
    print("Rejected 1010 and 1015 byte controls, shifted start, 13 shifted calls, 1021 byte flips")
    print("Raw context", {k: len(v["raw"])//2 for k,v in r["exact"].items()})
    print("Unmatched", {k: len(v["raw"])//2 for k,v in r["gaps"].items()})
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp) / "probe.rs"
        p.write_text(source(), encoding="utf-8")
        exe = p.with_suffix("")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", p, "-o", exe], check=True)
        subprocess.run([exe, "--test-threads=1"], check=True)


if __name__ == "__main__":
    main()
