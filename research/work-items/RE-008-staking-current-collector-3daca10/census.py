"""RE-008 #3928. Compare the two loops of the current-stake collector."""
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
PROBE = ITEMS / "RE-008-i3928-current-stakes-115/probe.rs"
ALLOC = ITEMS / "RE-008-staking-pending-step-3d6b810/allocator.rs"
LIB = ITEMS / "RE-008-staking-row208-3bcbc80/census.py"
Z = runpy.run_path(str(LIB))
Z["FLAGS"][8] = "-Cllvm-args=-import-instr-limit=135"
check, sha, fields, follow = (Z[k] for k in ("check", "sha", "fields", "follow"))
START = 0x3daca10
SLOTS = {0x64df480: 0x6355830, 0x64e4f48: 0x3c3f5a0, 0x64df498: 0x141e264,
         0x64df4a0: 0x635de30, 0x64e8d08: 0x4224b30, 0x64df4c0: 0x1680cab}
MEMCMP = 0x64dfb50
CALLS = [
    ("advance", 0x37c2ef0), ("call_mut", 0x42302d0), ("_rjem_malloc", 0x64df480),
    ("layout..Error", 0x42320d0), ("advance", 0x37c2ef0), ("resolve", 0x64e4f48),
    ("memcmp", MEMCMP), ("binary_search_by", 0x4553fd0), ("reserve", 0x43bd910),
    ("handle_error", 0x64df498), ("_rjem_sdallocx", 0x64df4a0), ("_Unwind_Resume", 0x63f0a50)]
CONTEXT = {
    0x4224130: [("active", 0x64e8d08), ("SpecFromIterNested", START), ("from_rows", 0x3cc5980),
                ("BTreeMap", 0x392cc20), ("_rjem_sdallocx", 0x64df4a0), ("L1Map", 0x42311a0),
                ("_Unwind_Resume", 0x63f0a50), ("panic_in_cleanup", 0x64df4c0)],
    0x42302d0: [CALLS[i] for i in (5, 6, 3, 7)],
    0x4553fd0: [CALLS[6]] * 5,
    0x43bd910: [CALLS[9], ("finish_grow", 0x43bd550), CALLS[9]],
}


def source():
    text = PROBE.read_text(encoding="utf-8")
    lo = text.index("impl<'a> Iterator for Rows")
    hi = text.index("#[inline(always)]", lo)
    text = text[:lo] + (HERE / "rows.rs").read_text(encoding="utf-8") + text[hi:]
    text = text.replace("mod allocator;", f'#[path="{ALLOC.resolve()}"] mod allocator;')
    return text.replace('"../RE-', f'"{ITEMS.resolve()}/RE-').replace(
        '"../../../src/', f'"{Path.cwd()}/src/')


def binding(r, spec):
    name, dst = spec
    kind = 9 if dst in SLOTS or dst == MEMCMP else 4
    check(name in r["symbol"] and r["kind"] == kind, "symbol or relocation kind")
    check(r["width"] == 4 and r["addend"] == -4, "field")


def compare(node, frames, src):
    fs = Z["build"](src, Z["THIN"])
    root, = fs["project"]
    def child(fn, i):
        return follow(fs, fn, fields(fn)[i])
    fn = child(root, 1)
    frame = frames[START]
    raw = fn[3].data()
    native = node.read(START, frame["end"] - START)
    refs = fields(fn)
    check((len(raw), len(native)) == (1223, 1223), "extent")
    plan = [dst for _, dst in CALLS]
    for r, spec in zip(refs, CALLS, strict=True):
        binding(r, spec)
        pos = r["offset"]
        opcode = bytes.fromhex("ff15" if r["kind"] == 9 else "e8")
        check(raw[pos-len(opcode):pos] == opcode, "opcode")
        r["destination"] = hex(spec[1])
    placed = Z["place"](raw, START, len(native), refs, plan)
    check(placed == native and placed != node.read(START + 1, len(native)), "placement")
    for i in range(len(plan)):
        bad = plan.copy()
        bad[i] += 1
        check(Z["place"](raw, START, len(native), refs, bad) != native, "redirected edge")
    for i in range(len(raw)):
        altered = bytearray(raw)
        altered[i] ^= 1
        try:
            linked = Z["place"](altered, START, len(native), refs, plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"] + 4 for r in refs),
                  "unexpected rejection")
        else:
            check(linked != native, "undetected byte flip")
    context = {}
    for base, f in zip(CONTEXT, [root, child(fn, 1), child(fn, 7), child(fn, 8)], strict=True):
        data = f[3].data()
        n = frames[base]["end"] - base
        target = node.read(base, n)
        rel = fields(f)
        for r, spec in zip(rel, CONTEXT[base], strict=True):
            binding(r, spec)
        dests = [dst for _, dst in CONTEXT[base]]
        check(Z["place"](data, base, n, rel, dests) == target, "context")
        context[hex(base)] = dict(frame=frames[base], raw=data.hex(), target=sha(target),
                                  equal=sum(x == y for x, y in zip(data, target, strict=True)),
                                  refs=rel, destinations=dests, cfi=Z["cfi"](node, frames[base], f))
    check(child(fn, 0)[2].name == child(fn, 4)[2].name, "step")
    check(child(fn, 3)[2].name == child(child(fn, 1), 2)[2].name, "error")
    step = child(fn, 0)
    gaps = [Z["gaps"](node, frames, a, f) for a, f in
            [(0x37c2ef0, step), (0x37c2ef0, child(step, 0)), (0x42320d0, child(fn, 3))]]
    check([len(r["raw"]) // 2 for r in gaps] == [5, 520, 99], "callee sizes")
    for slot, dest in SLOTS.items():
        check(node.relative(slot) == dest, "GOT")
    return dict(**frame, source_offset=0, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(),
                raw_equal=sum(x == y for x, y in zip(raw, native, strict=True)),
                target_sha256=sha(native), source_body_sha256=sha(raw), relocations=refs,
                cfi=Z["cfi"](node, frame, fn), context=context, gaps=gaps)


def by_value(text):
    for old, new in [("owner: &Address) -> Result", "owner: Address) -> Result"),
                     ("resolve(state, &owner)", "resolve(state, owner)"),
                     ("profiles.get(owner)", "profiles.get(&owner)")]:
        check(old in text, "probe drift")
        text = text.replace(old, new)
    return text


WINDOW_PREFIX = "node115-staking-current-collector-3daca10"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check((r["start"], r["end"]) == (START, START + 1223) and len(r["relocations"]) == 12
          and r["source_body_sha256"] == bodies_sha and sha(bytes.fromhex(r["placed"])) == r["target_sha256"],
          "record")
    doc, body = [str(ITEMS / HERE.name / f) for f in ("census.json", "bodies.bin")]
    row = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=START, end=r["end"],
               label="Current stake by owner filtered by active signer (0x3daca10)",
               target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO, layout-equivalent staking projection",
               source=dict(path=body, offset=0, encoding="binary", length=1223, body_sha256=bodies_sha),
               boundary_basis="Full #115 FDE and Rust STT_FUNC, call at 0x4224227, CFI and LSDA",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc: census_sha, body: bodies_sha})


def main():
    node = Z["Node"]()
    elf = ELFFile(io.BytesIO(node.data))
    m, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
          if r["r_offset"] == MEMCMP]
    check(m["r_info_type"] == 6 and not m["r_addend"] and
          elf.get_section_by_name(".dynsym").get_symbol(m["r_info_sym"]).name == "memcmp", "memcmp")
    frames = {r["start"]: r for r in Z["eh_frame_records"](node.data)[1]}
    src = by_value(source())
    r = compare(node, frames, src)
    check(r == compare(node, frames, src), "second build")
    negative = Z["build"](source(), Z["THIN"])
    caller, = negative["project"]
    old = follow(negative, caller, fields(caller)[1])
    check(len(old[3].data()) == 1207 and len(fields(old)) == 12, "borrow control")
    wrong = Z["build"](src.replace("stake.current;", "stake.minimum;"), Z["THIN"])
    host, = wrong["project"]
    bad = follow(wrong, host, fields(host)[1])
    check(host[3].data().hex() == r["context"]["0x4224130"]["raw"], "caller control")
    check(len(bad[3].data()) == 1223 and
          bytes.fromhex(r["raw"])[0x9d:0xa1] == bytes.fromhex("488b4a08") and
          bad[3].data()[0x9d:0xa0] == bytes.fromhex("488b0a"), "stake control")
    inputs = [PROBE, ALLOC, LIB, ITEMS / "RE-008-staking-jail-weights-3d6f520/census.py",
              ITEMS / "RE-008-node115-staking-identity-batch-1/verify.py", Path("src/node115-base/src/l1_map.rs"),
              ITEMS / "RE-012-node115-home-node-gate/model/l1/src/lib.rs"]
    out = dict(node=sha(node.data), inputs={str(f): sha(f.read_bytes()) for f in inputs},
               flags=Z["FLAGS"] + Z["THIN"], records=[r], slots={hex(k): hex(v) for k, v in SLOTS.items()},
               borrowed=dict(raw=old[3].data().hex(), fields=fields(old)), minimum=bad[3].data().hex())
    packet = HERE / "census.json"
    body = HERE / "bodies.bin"
    if sys.argv[1:] == ["--write"]:
        packet.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        body.write_bytes(bytes.fromhex(r["raw"]))
    check(json.loads(packet.read_text(encoding="utf-8")) == out and body.read_bytes().hex() == r["raw"], "records")
    build_delta([r], sha(body.read_bytes()), sha(packet.read_bytes()))
    print(out["node"])
    print("0x3daca10: two identical builds,", r["raw_equal"], "raw of 1223, all 12 fields placed, CFI and LSDA equal")
    print("1207 borrowed,",len(bad[3].data()),"minimum, +1 start, 12 redirected edges and 1223 byte flips rejected")
    for k, v in r["context"].items():
        print(k, v["equal"], "raw equal of", len(v["raw"]) // 2, "placed equal, fields", len(v["refs"]))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp) / "probe.rs"
        p.write_text(src, encoding="utf-8")
        exe = p.with_suffix("")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", p, "-o", exe], check=True)
        subprocess.run([exe, "--test-threads=1"], check=True)


if __name__ == "__main__":
    main()
