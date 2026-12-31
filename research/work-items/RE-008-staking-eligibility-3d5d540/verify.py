"""RE-008 #3928. Follow the eligibility collector and distinguish membership from get."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
unwind = runpy.run_path(str(HERE / "unwind.py"))["compare"]
ITEMS = Path("research/work-items")
MAP = Path("src/node115-base/src/l1_map.rs")
ALLOC = ITEMS / "RE-008-staking-pending-step-3d6b810/allocator.rs"
LIB = ITEMS / "RE-008-staking-row208-3bcbc80/census.py"
Z = runpy.run_path(str(LIB))
fields, follow, sha, check = (Z[k] for k in ("fields", "follow", "sha", "check"))
BASE = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Crelocation-model=pic"]
LIBRARY = BASE + ["--crate-name=lookup", "-Ccodegen-units=16",
                  "-Cllvm-args=-import-instr-limit=100", "lookup.rs", "--crate-type=rlib"]
EXTERN = ["--extern", "lookup=liblookup.rlib"]
BUILD = BASE + ["--crate-name=p", "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=100",
                "probe.rs"] + Z["THIN"] + EXTERN + ["-Cllvm-args=-inline-threshold=225"]
START = 0x3d5d540
CMP, FREE, RESUME = 0x64dfb50, 0x64df4a0, 0x63f0a50
TARGETS = [CMP, 0x4554cb0, CMP, 0x35bdfb0, 0x45523a0, 0x4551930, CMP, FREE, RESUME]
ROLES = ["memcmp", "binary_search_by", "memcmp", "search_tree", "binary_search_by",
         "binary_search_by", "memcmp", "_rjem_sdallocx", "_Unwind_Resume"]


def build(control=False, tests=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        marker = "    pub fn get(&self, key:"
        source = MAP.read_text()
        check(source.count(marker) == 1, "map insertion")
        source = source.replace(marker, (HERE / "member.rs").read_text() + "\n" + marker)
        (d / "map.rs").write_text(source)
        lookup = (HERE / "lookup.rs").read_text()
        if tests:
            lookup += (HERE / "state.rs").read_text()
            (d / "tests.rs").write_bytes((HERE / "tests.rs").read_bytes())
        (d / "lookup.rs").write_text(lookup)
        (d / "allocator.rs").write_bytes(ALLOC.read_bytes())
        probe = (HERE / "probe.rs").read_text()
        if control:
            probe = probe.replace("!s.profiles.contains_key(&key)", "s.profiles.get(&key).is_none()")
        (d / "probe.rs").write_text(probe)
        subprocess.run(LIBRARY, cwd=d, check=True)
        if tests:
            subprocess.run(BASE + ["--test", "probe.rs"] + EXTERN, cwd=d, check=True)
            result = subprocess.run(["./probe", "--nocapture", "--test-threads=1"],
                                    cwd=d, check=True, text=True, capture_output=True)
            check("229376 mixed eligibility cases passed" in result.stdout, "logical tests")
            check("18 empty or zero-budget cases passed" in result.stdout, "empty cases")
            print("18 empty or zero-budget cases passed")
            print("229376 mixed eligibility cases passed")
            return
        subprocess.run(BUILD, cwd=d, check=True)
        funcs = {}
        for path in sorted(d.glob("lib.*.rcgu.o")):
            if not path.name.startswith(("lib.p.", "lib.lookup.")):
                continue
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            tab = obj.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                    sec = obj.get_section(sym["st_shndx"])
                    check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "symbol bounds")
                    funcs.setdefault(sym.name, []).append((obj, tab, sym, sec))
        root, = funcs["project"]
        edge, = fields(root)
        check("from_iter_in_place" in edge["symbol"] and edge["kind"] == 4, "entry")
        return funcs, root, follow(funcs, root, edge)


def transfers(data):
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(data, 0))
    check(sum(i.size for i in ins) == len(data), "decode")
    ops = [i for i in ins if i.mnemonic.startswith("j") or i.mnemonic in ("call", "ret")]
    rows = []
    for op in ops:
        dst = None
        if op.mnemonic.startswith("j"):
            target = int(op.op_str, 0)
            check(any(i.address == target for i in ins), "instruction boundary")
            dst = next(j for j, i in enumerate(ops) if i.address >= target)
        rows.append([op.address, op.mnemonic, dst])
    return rows


def shape(rows):
    return [row[1:] for row in rows]


def search(node, frames, fn, start):
    frame = frames[start]
    size = frame["end"] - start
    native = node.read(start, size)
    data = fn[3].data()
    refs = fields(fn)
    for ref in refs:
        p = ref["offset"]
        check(ref["kind"] == 9 and ref["symbol"] == "memcmp" and
              data[p-3:p].endswith((b"\xff\x15", b"\x4c\x8b\x2d")), "memcmp GOT")
    dests = [CMP]*len(refs)
    placed = Z["place"](data, start, size, refs, dests)
    check(native == placed and placed != node.read(start+1, size), "search placement")
    for j in range(len(refs)):
        bad = dests.copy()
        bad[j] += 1
        check(Z["place"](data, start, size, refs, bad) != native, "shift slot")
    for j in range(size):
        altered = bytearray(data)
        altered[j] ^= 1
        try:
            changed = Z["place"](altered, start, size, refs, dests)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= j < r["offset"]+4 for r in refs), "field")
        else:
            check(changed != native, "search mutation")
    return dict(frame=frame, raw=data.hex(), placed=placed.hex(), refs=refs, slot=hex(CMP),
                symbol=fn[2].name, raw_equal=sum(a == b for a, b in zip(data, native, strict=True)),
                unwind=Z["cfi"](node, frame, fn))


def replay(node, frames, native):
    funcs, root, fn = build()
    data = fn[3].data()
    refs = fields(fn)
    actual, emitted = transfers(native), transfers(data)
    check(len(data) != len(native) and shape(actual) == shape(emitted), "partial comparison")
    for idx, predicate in [(15, "4885c00f85"), (25, "4883b808030000000f84"), (34, "483b81080300000f82")]:
        raw = bytes.fromhex(predicate)
        for body, rows in [(native, actual), (data, emitted)]:
            pos = rows[idx][0] + 2
            check(body[pos-len(raw):pos] == raw, "profile or threshold predicate")
    sites = [p for p, op, _ in actual if op == "call"]
    compiled = [p for p, op, _ in emitted if op == "call"]
    helpers = []
    for p, q, dst, name, r in zip(sites, compiled, TARGETS, ROLES, refs, strict=True):
        got = dst in (CMP, FREE)
        opcode = b"\xff\x15" if got else b"\xe8"
        offset = p + len(opcode)
        check(data.startswith(opcode, q) and native.startswith(opcode, p) and
              r["kind"] == (9 if got else 4) and r["offset"] == q+len(opcode) and
              name in r["symbol"], "call role")
        check(START+offset+4+struct.unpack_from("<i", native, offset)[0] == dst, "call target")
        r.update(target_offset=offset, destination=hex(dst))
        if name in ("binary_search_by", "search_tree"):
            helpers.append(search(node, frames, follow(funcs, fn, r), dst))
    metadata = unwind(Z, node, frames[START], fn, native)
    return dict(root=root[3].data().hex(), edge=fields(root), symbol=fn[2].name, refs=refs,
                raw=data.hex(), emitted=emitted, actual=actual, helpers=helpers, unwind=metadata)


def main():
    node = Z["Node"]()
    frames = {r["start"]: r for r in Z["eh_frame_records"](node.data)[1]}
    check(frames[START]["end"] == 0x3d5daa8 and frames[0x3bcc5b0]["end"] == 0x3bcc709, "extent")
    edge = node.read(0x3bcc5e7, 5)
    check(edge == b"\xe8"+struct.pack("<i", START-0x3bcc5ec), "caller")
    elf = ELFFile(io.BytesIO(node.data))
    for sec, slot, kind, name in [(".rela.dyn", CMP, 6, "memcmp"), (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        rel, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
        check(rel["r_info_type"] == kind and
              elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == name, name)
    check(node.relative(FREE) == 0x635de30 and
          node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "cleanup")
    native = node.read(START, frames[START]["end"]-START)
    r = replay(node, frames, native)
    check(r == replay(node, frames, native), "repeat")
    _, _, wrong = build(control=True)
    raw = wrong[3].data()
    negative = transfers(raw)
    check(shape(negative) != shape(r["actual"]), "get control")
    check(len(r["actual"]) == 54 and len(r["helpers"]) == 4, "coverage")
    for p, op, _ in r["actual"]:
        if op in ("je", "jne", "jb", "jae"):
            bad = bytearray(native)
            bad[p+(native[p] == 15)] ^= 1
            check(shape(transfers(bad)) != shape(r["actual"]), "invert jcc")
    inputs = [MAP, ALLOC, LIB, ITEMS / "RE-008-staking-jail-weights-3d6f520/census.py",
              ITEMS / "RE-008-node115-staking-identity-batch-1/verify.py"]
    doc = dict(node=sha(node.data), inputs={str(p): sha(p.read_bytes()) for p in inputs},
               commands=[LIBRARY, BUILD], frame=frames[START], caller=frames[0x3bcc5b0],
               edge=edge.hex(), native=native.hex(), candidate=r,
               get_control=dict(raw=raw.hex(), refs=fields(wrong), transfers=negative))
    output = HERE / "comparison.json"
    if sys.argv[1:] == ["--write"]:
        output.write_text(json.dumps(doc, indent=2, sort_keys=True)+"\n")
    check(json.loads(output.read_bytes()) == doc, "stored evidence")
    print(doc["node"])
    print("0x3d5d540 unmatched", len(r["raw"])//2, "vs", len(native), "transfers", len(r["actual"]),
          "get control", len(raw), len(negative), "transfers")
    for h in r["helpers"]:
        print(hex(h["frame"]["start"]), h["raw_equal"], "raw of", len(h["raw"])//2,
              "placed equal, fields", len(h["refs"]), "CFI padding", h["unwind"]["extra_nops"])
    print("Cleanup covers calls 2-6. Rejected eight CFI and LSDA mutations.")
    print("Two identical builds. Rejected 36 inverted branches, shifted starts, 16 slot shifts and 1662 helper flips.")
    build(tests=True)


if __name__ == "__main__":
    main()
