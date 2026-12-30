"""Compare the node #115 vote caller, actual lock update and both map branches."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

ITEMS = Path("research/work-items")
OLD = ITEMS / "RE-008-node115-staking-identity-batch-18"
sys.path[:0] = [str(ITEMS / "RE-008-staking-jail-weights-3d6f520"), str(OLD)]
from census import NODE, check, eh_frame_records, record, sha, unwind, FILE
from verify import base, batch_4, check_data

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-staking-vote-locks-4221ca0"
LOCK, SEARCH, NEXT = 0x4221ca0, 0x4551930, 0x4505a10
VOTE, END, PLAN = base.FUNCTIONS["vote"]
MEM = 0x64dfb50
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=cdylib", "--crate-name=p",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
         "-Csave-temps", "-Clinker=true", "-Cllvm-args=-threads=2", "probe.rs", "-o", "lib.so"]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["frame"]["start"] == LOCK and r["frame"]["end"] == 0x4221f3c and
          r["source_length"] == 667 and r["source_body_sha256"] == bodies_sha, "extent")
    doc = str(ITEMS / HERE.name / "census.json")
    path = str(ITEMS / HERE.name / "bodies.bin")
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115",
             label="Governance vote extends every user delegation lock (0x4221ca0)",
             start=LOCK, end=0x4221f3c, comparison_mode="extent-mismatch",
             source_kind="Rust 1.95.0 ThinLTO with voting caller and both map helpers",
             boundary_basis="Complete #115 FDE and complete Rust STT_FUNC, no alignment credit",
             target_body_sha256=r["target_body_sha256"], evidence=doc,
             source=dict(path=path, encoding="binary", offset=0, length=667, body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={doc: census_sha, path: bodies_sha})


def source():
    s = (OLD / "probe.rs").read_text(encoding="utf-8")
    check(sha(s.encode()) == "62d28e845c0730643d3e01b7bcf4d922648ab4fa2df3ee771ab1b77cd605c8ca", "base")
    s = s[:s.index("    impl Delegations {")] + s[s.index("    impl Staking {"):]
    s = s.replace("    use std::hint::black_box;", "")
    s = s.replace("pub mod l1_map {", "pub mod l1_map {\n" + (HERE / "rows.rs").read_text(encoding="utf-8"))
    s = s.replace("pub struct Delegations([u64; 8]);", (HERE / "layout.rs").read_text(encoding="utf-8"))
    s = s.replace("self.delegations.extend(*user, &{ proposal.end });",
                  "crate::staking::extend(&mut self.delegations, *user, proposal.end);")
    return s + (HERE / "locks.rs").read_text(encoding="utf-8")


def test(s):
    # The test binary uses the system allocator and only calls extend.
    s = s[:s.index("use std::alloc")] + s[s.index("#[derive"):]
    s = s.replace("pub mod time {", """pub mod time {
    pub fn stamp(day: i32, secs: u32, frac: u32) -> Moment {
        Moment { date: Date(NonZeroI32::new(day).unwrap()), time: Time { secs, frac } }
    }
""")
    s = s[:s.index("    unsafe extern \"Rust\"")] + "}\n" + (HERE / "locks.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp) / "test.rs").write_text(s + (HERE / "check.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes",
                        "--test", "test.rs", "-o", "bounds"], cwd=tmp, check=True)
        out = subprocess.check_output(["./bounds"], cwd=tmp, text=True)
        check("1 passed; 0 failed" in out, "boundary test")


def build(s):
    funcs = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "probe.rs").write_text(s, encoding="utf-8")
        subprocess.run(FLAGS, cwd=root, check=True)
        for path in root.glob("lib.p.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                    sec = obj.get_section(sym["st_shndx"])
                    check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                    funcs.setdefault(sym.name, []).append((obj, syms, sym, sec))
    return funcs


def fields(fn):
    obj, syms, _, sec = fn
    rel = obj.get_section_by_name(".rela" + sec.name)
    result = []
    for r in rel.iter_relocations() if rel else []:
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        check(r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9), "relocation")
        p = r["r_offset"]
        check(sec.data()[p:p+4] == bytes(4), "nonzero operand")
        result.append((p, r["r_info_type"], name))
    return result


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


def plans(at, rel):
    if at == VOTE:
        return [item[3] for item in PLAN]
    if at == NEXT:
        return [0x648f338, 0x64df830, 0x648f350, 0x64df830]
    if at == 0x392f690:
        return [0x3908d80]
    if at == 0x370a660:
        return [0x3513d50, 0x64df480, 0x64df490, 0x4585c0, 0x6465080, 0x64df730]
    check(at in (SEARCH, 0x455ba20, 0x4557170, 0x4556850) and
          all((kind, name) == (9, "memcmp") for _, kind, name in rel), "search bindings")
    return [MEM] * 5


def placed(data, at, edges):
    buf = bytearray(data)
    for p, _, _, dest in edges:
        check(buf[p:p+4] == bytes(4), "input field")
        struct.pack_into("<i", buf, p, dest - (at+p+4))
    return bytes(buf)


def compare(node, frames, funcs):
    def get(name):
        fn, = funcs[name]
        return fn

    vote = get("vote")
    rel = fields(vote)
    for (p, kind, name), (offset, expected, part, _, _) in zip(rel, PLAN, strict=True):
        check((p, kind) == (offset, expected) and part in name, "vote relocation")
    update = get(rel[5][2])
    raw = update[3].data()
    check(frames[LOCK]["end"] == 0x4221f3c and len(raw) == 667, "unmatched extent")
    edges = fields(update)
    check([(p, k) for p, k, _ in edges] == [(68, 9), (242, 4), (511, 4), (576, 4)]
          and edges[0][2] == "memcmp" and "binary_search_by" in edges[1][2]
          and edges[2][2] == edges[3][2] and "RowsMut" in edges[2][2], "lock edges")
    native = node.read(LOCK, 668)
    row = dict(frame=frames[LOCK], source_length=len(raw), source_body_sha256=sha(raw),
               target_body_sha256=sha(native), target=native.hex(), symbol=update[2].name, calls=edges,
               object_unwind=[s.hex() for s in unwind(update[0], update[2], update[1])],
               target_fde=record(node.read(frames[LOCK]["fde"], 128), 0).hex())
    work = [(VOTE, vote), (SEARCH, get(edges[1][2])), (NEXT, get(edges[2][2]))]
    for (_, _, name), (_, kind, _, dest, _) in zip(rel, PLAN, strict=True):
        if kind == 4 and dest not in (LOCK, 0x63f0a50):
            work.append((dest, get(name)))
    matches, failures = {}, {}
    for at, fn in work:
        obj, syms, sym, section = fn
        data = section.data()
        frame = frames[at]
        target = node.read(at, frame["end"]-at)
        refs = fields(fn)
        rec = dict(symbol=sym.name, frame=frame, raw=data.hex(), target=target.hex())
        if len(data) != len(target):
            failures[hex(at)] = dict(**rec, fields=refs)
            continue
        dests = plans(at, refs)
        bindings = [(*r, d) for r, d in zip(refs, dests, strict=True)]
        if at == NEXT:
            for (p, kind, name, addr), loc in zip(bindings[::2], [(560, 47), (173, 36)]):
                check(kind == 2 and node.relative(addr) == 0x43a956 and
                      node.read(addr+8, 16) == struct.pack("<QII", 95, *loc), "Location")
                check(obj.get_section_by_name(name).data() == node.read(addr, 24), "object Location")
                ptr, = obj.get_section_by_name(".rela"+name).iter_relocations()
                string = obj.get_section(syms.get_symbol(ptr["r_info_sym"])["st_shndx"])
                check((ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0) and
                      string.data()[:95] == FILE == node.read(0x43a956, 95), "file path")
            check(all(k == 9 and "unwrap_failed" in s for _, k, s, _ in bindings[1::2]), "panic")
        check(placed(data, at, bindings) == target, hex(at))
        for i, (p, k, name, d) in enumerate(bindings):
            wrong = bindings.copy()
            wrong[i] = (p, k, name, d+1)
            check(placed(data, at, wrong) != target, "bad destination")
        if hex(at) in matches:
            check(at == 0x4557170 and matches[hex(at)]["raw"] == data.hex(), "duplicate")
            matches[hex(at)]["second_symbol"] = sym.name
            continue
        matches[hex(at)] = dict(**rec, bindings=bindings, unwind=cfi(node, frame, fn),
                                raw_equal=sum(x == y for x, y in zip(data, target, strict=True)))
    check(len(matches) == 8 and "second_symbol" in matches["0x4557170"], "unique targets")
    check(set(failures) == {"0x3da9870", "0x3908d80", "0x388a130", "0x454c990"}, "gaps")
    return raw, row, matches, failures



def order(data, native):
    """Check the decision and both sources of the 12-byte write in each complete body."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    decoded = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(data, 0))
    check(sum(i.size for i in decoded) == len(data) and decoded[-1].mnemonic == "ret", "decode")
    code = {i.address: (i.mnemonic, i.op_str) for i in decoded}
    for mnemonic, operand in code.values():
        if mnemonic.startswith("j"):
            check(int(operand, 16) in code, "branch boundary")
    # Source register for the requested deadline, and offset of the old value.
    reg, old = ("rax", 8) if native else ("rbx", 0)
    load = 0x1f8 if native else 0x20c
    if native:
        check(code[0x11] == ("mov", "qword ptr [rsp], rdx") and
              code[0x1f4] == ("mov", "rax, qword ptr [rsp]"), "deadline spill")
        check(code[0x211] == ("lea", "r13, [rsp + 8]"), "existing address")
    else:
        check(code[0x216] == ("mov", "r13, rsp"), "existing address")
    for off, dst, displacement in [(0, "ebp", ""), (2, "r15d", " + 4"), (6, "r12d", " + 8")]:
        check(code[load+off] == ("mov", f"{dst}, dword ptr [{reg}{displacement}]"), "deadline")
    choose = ("mov", "rax, qword ptr [rsp]" if native else "rax, rbx")
    def stack(i):
        delta = i + old
        return "[rsp]" if not delta else f"[rsp + {delta if delta < 10 else hex(delta)}]"
    decision = [pair for a, pair in code.items() if 0x249 <= a < 0x289 and pair[0] != "nop"]
    check(decision == [
        ("mov", "eax, dword ptr [rdx + 0x10]"), ("mov", "dword ptr "+stack(8)+", eax"),
        ("mov", "rax, qword ptr [rdx + 8]"), ("mov", "qword ptr "+stack(0)+", rax"),
        ("cmp", "ebp, eax"), ("setl", "cl"), ("jne", "0x280"),
        ("cmp", "r15d, dword ptr "+stack(4)), ("setb", "cl"), ("jne", "0x280"),
        choose, ("cmp", "r12d, dword ptr "+stack(8)), ("jb", "0x220"), ("jmp", "0x223"),
        choose, ("test", "cl, cl"), ("jne", "0x220"), ("jmp", "0x223")], "signed/unsigned order")
    check([p for a, p in code.items() if 0x220 <= a < 0x23c] == [
        ("mov", "rax, r13"), ("add", "rdx, 8"), ("mov", "ecx, dword ptr [rax + 8]"),
        ("mov", "dword ptr [rsp + 0x38], ecx"), ("mov", "rax, qword ptr [rax]"),
        ("mov", "qword ptr [rsp + 0x30], rax"), ("mov", "dword ptr [rdx + 8], ecx"),
        ("mov", "qword ptr [rdx], rax")], "write")
    return [(hex(a), *p) for a, p in code.items() if a >= min(load, 0x1f8)]


def direct_sites(binary):
    sec = ELFFile(io.BytesIO(binary)).get_section_by_name(".text")
    data = sec.data()
    sites = []
    for op in (b"\xe8", b"\xe9"):
        i = data.find(op)
        while 0 <= i <= len(data)-5:
            va = sec["sh_addr"]+i
            if va+5+struct.unpack_from("<i", data, i+1)[0] == LOCK:
                sites.append([op.hex(), hex(va)])
            i = data.find(op, i+1)
    return sites


def main():
    node = base.Node()
    check(sha(node.data) == NODE, "node #115")
    frames = {f["start"]: f for f in eh_frame_records(node.data)[1]}
    check_data(node)
    batch_4.check_slots(node)
    check(frames[VOTE]["end"] == END and node.relative(0x64df830) == 0x1680c10, "caller/unwrap")
    sites = direct_sites(node.data)
    check(["e8", "0x3c3423d"] in sites, "vote calls lock update")
    for at, opcode, dest in [(0x4221ce0, "488b2d", MEM), (0x4221d91, "e8", SEARCH),
                             (0x4221ea7, "e8", NEXT), (0x4221edf, "e8", NEXT)]:
        op = bytes.fromhex(opcode)
        p = at+len(op)
        check(node.read(at, len(op)) == op and p+4+int.from_bytes(node.read(p, 4), "little",
              signed=True) == dest, "native edge")
    s = source()
    test(s)
    raw, row, matches, misses = compare(node, frames, build(s))
    check((raw, row, matches, misses) == compare(node, frames, build(s)), "two builds")
    target = bytes.fromhex(row["target"])
    row["native_order"] = order(target, True)
    row["compiled_order"] = order(raw, False)
    for payload, native in [(target, True), (raw, False)]:
        check(payload.count(b"\x0f\x9c\xc1") == 1, "setl")
        try:
            order(payload.replace(b"\x0f\x9c\xc1", b"\x0f\x92\xc1"), native)
        except ValueError as error:
            check(str(error) == "signed/unsigned order", "wrong rejection")
        else:
            raise ValueError("accepted unsigned date")
    controls = {}
    for label, old, new in [("minimum", ".max(until)", ".min(until)"),
                            ("wider", "pub(crate) wei: u64,", "pub(crate) wei: [u64; 2],")]:
        check(s.count(old) == 1, "variant")
        funcs = build(s.replace(old, new))
        vote, = funcs["vote"]
        alt, = funcs[fields(vote)[5][2]]
        data = alt[3].data()
        step, = funcs[fields(alt)[2][2]]
        check(vote[3].data().hex() == matches[hex(VOTE)]["raw"], "same caller")
        check(data != raw, "changed lock update")
        same = step[3].data().hex() == matches[hex(NEXT)]["raw"]
        check(same == (label == "minimum"), "iterator stride control")
        controls[label] = dict(extend=data.hex(), iterator=step[3].data().hex(), same_iterator=same)
    total = 0
    for key, r in matches.items():
        at = int(key, 16)
        data = bytes.fromhex(r["raw"])
        target = bytes.fromhex(r["target"])
        total += len(data)
        check(node.read(at+1, len(data)) != target, "shifted start")
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            try:
                candidate = placed(bad, at, r["bindings"])
            except ValueError:
                check(any(p <= i < p+4 for p, *_ in r["bindings"]), "mutation in operand")
            else:
                check(candidate != target, "mutation outside operand")
    doc = dict(target_sha256=NODE, source_sha256=sha(s.encode()), flags=FLAGS, records=[row],
               rel32_sites=sites, placed=matches, other_mismatches=misses, controls=controls)
    for path, data in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/path).write_bytes(data)
        check((HERE/path).read_bytes() == data, path)
    print("Linux #115", NODE)
    print("Two builds, Rust lock boundaries, native call sites", sites)
    print("Signed day, unsigned seconds and fraction, 12-byte write. Unsigned date rejected in both.")
    print("0x4221ca0 unmatched", len(raw), "vs 668, no alignment")
    for group in (matches, misses):
        for key, rec in group.items():
            size = len(rec["target"])//2
            if "bindings" in rec:
                print(key, "raw", rec["raw_equal"], "placed", size, "fields", len(rec["bindings"]),
                      "CFI extra nops", rec["unwind"]["extra_nops"], "LSDA", len(rec["unwind"]["lsda"])//2)
            else:
                print(key, "unmatched", len(rec["raw"])//2, "vs", size)
    print(total, "mutations, shifted starts and wrong placements rejected")
    for name, record_ in controls.items():
        print(name, "unchanged vote, update", len(record_["extend"])//2,
              "iterator", len(record_["iterator"])//2, "same iterator", record_["same_iterator"])


if __name__ == "__main__":
    main()
