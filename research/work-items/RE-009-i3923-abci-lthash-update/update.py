"""RE-009 #3923. Compare the #115 storage replacement including both counter paths."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-009-i3923-abci-lthash-erase"
sys.path.insert(0, str(BASE))
import check_lt as lt
from check_lt import ROOT, Target, edges, compare, require, sha, load, upsert_windows
from verify import SHA

START, END, CALLERS = lt.SPECS["update"]
OLD = "self.bytes = self.bytes.saturating_add(v.len() as u64);"
DEST = [0x3d48700, 0x64df4a0, 0x3c29370, 0x36c6100, 0x3c29370, 0x36c6100, 0x3d49270]


def build(out, source):
    require(sha(lt.PROBE.read_bytes()) == "1f89570c96e810ab096f600c49af190b0b4c952a4493f1c488efc58a0d656d38",
            "allocator hash")
    (out / "allocator.rs").write_text(lt.PROBE.read_text().split("use std::io::")[0])
    (out / "probe.rs").write_text(source)
    subprocess.run(lt.FLAGS, check=True, cwd=out)
    return (out / "probe.o").read_bytes()


def inspect(t, obj):
    elf = ELFFile(io.BytesIO(obj))
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("update")
    sec = elf.get_section(sym["st_shndx"])
    src, native = sec.data(), t.body(START)
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64" and
            sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
            sec.name == ".text.update" and len(src) == sym["st_size"] == len(native) == END-START,
            "extent")
    for caller, site in CALLERS:
        require(any(i.address == site and i.mnemonic == "call" and dest == START
                    for i, dest in edges(t, caller, t.body(caller)).values()), hex(site))
    print("callers", [hex(s) for _, s in CALLERS])
    fields = edges(t, START, native)
    rows = []
    require(len(fields) == len(DEST), "field count")
    for (off, kind, add, name), dest in zip(sorted(lt.relocs(elf, sec.name)), DEST, strict=True):
        i, va = fields[off]
        role = lt.ROLES[dest]
        require(i.mnemonic == "call" and va == dest and add == -4 and src[off:off+4] == bytes(4),
                "operand")
        if role == "sdallocx":
            require(kind == 9 and name == role and t.relative[dest] == 0x635de30, "free slot")
        else:
            require(kind == 4 and name.startswith(f".text._ZN5probe{len(role)}{role}17h")
                    and t.body(dest), role)
        rows.append(dict(offset=off, kind=kind, width=4, addend=add, symbol=name, role=role,
                         site=i.address, destination=dest, resolved=t.relative.get(dest, dest)))
        print(hex(i.address), hex(off), role, hex(dest), hex(rows[-1]["resolved"]))
    m = compare(src, native, rows)
    require(m["relocation_qualified"] and m["equal_non_relocation_bytes"] == 661, "byte comparison")
    print(hex(START), hex(END), "raw", m["raw_equal_bytes"], "/ 689, nonrelocation 661 / 661")
    ins = list(t.disassemble(START, native))
    dynamic, = [i.address for i in ins if i.mnemonic == "call" and i.op_str == "qword ptr [rax]"]
    moves = [i.address for i in ins if i.mnemonic == "cmovae" and i.op_str == "rdx, rcx"]
    require(moves == [0x3c289a0, 0x3c289ab], "carry selects")
    print("dynamic cleanup", hex(dynamic), "cmovae", list(map(hex, moves)))
    for off in fields:
        bad = bytearray(native)
        bad[off] ^= 1
        require(compare(src, bad, rows)["relocation_qualified"] and
                edges(t, START, bad)[off][1] != fields[off][1], "masked field")
    for pos in (0, moves[0]-START+2, moves[1]-START+2,
                native.index(bytes.fromhex("660ff9c1"))+2, native.index(bytes.fromhex("660ffdc8"))+2):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not compare(src, bad, rows)["relocation_qualified"], "instruction control")
    for wrong in (src[:-1], src+b"\0"):
        try:
            compare(wrong, native, rows)
        except ValueError:
            continue
        raise ValueError("accepted unequal extent")
    print("reject 7 field edits, entry, both selects, psubw, paddw, truncation, extension")
    return dict(start=START, end=END, callers=CALLERS, source_sha256=sha(src), target_sha256=sha(native),
                relocations=rows, dynamic_cleanup=dynamic, comparison=m,
                unwind=lt.frame(t, START, elf, sec.name)), src


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    t = Target()
    base = (BASE/"probe.rs").read_text()
    require(sha(base.encode()) == "224a74360a0e6aecd9d342eba397510d8ccab69749f18c102b47dcd9d64fcb1a"
            and base.count(OLD) == 1, "base probe")
    source = base.replace(OLD, "self.bytes = updated_bytes(self.bytes, v.len() as u64);")
    source += "\n" + (HERE/"count.rs").read_text()
    print("RE-009 #3923 node #115", SHA)
    print(" ".join(lt.FLAGS))
    with TemporaryDirectory(dir=ROOT/"work") as a, TemporaryDirectory(dir=ROOT/"work") as b:
        obj = build(Path(a), source)
        require(obj == build(Path(b), source), "build drift")
        print("two identical objects", sha(obj))
        row, body = inspect(t, obj)
        print("CIE and CFI equal, LSDA absent")
        old = build(Path(a), base)
        elf = ELFFile(io.BytesIO(old))
        prior = elf.get_section_by_name(".text.update").data()
        record = json.loads((BASE/"records.json").read_text())["records"][-1]
        require(sha(prior) == record["source_body_sha256"] and
                sum(x == y for x,y in zip(prior, t.body(START), strict=True)) == 634 and
                0x1eb in [r[0] for r in lt.relocs(elf, ".text.update")], "prior negative")
        print("original control", sha(prior), "raw 634 / 689, second expand at +0x1eb vs +0x1ef")
    data = dict(node115_sha256=SHA, rustc=lt.FLAGS, probe_sha256=sha(source.encode()),
                object_sha256=sha(obj), original_sha256=sha(prior), record=row)
    if args.measure:
        return
    files = {"records.json": (json.dumps(data, indent=2, sort_keys=True)+"\n").encode(), "body.bin": body}
    pins = {str((HERE/k).relative_to(ROOT)): sha(v) for k, v in files.items()}
    evidence, code = pins
    window = dict(id="node115-fp-abci-lthash-update-3c287d0", component="abci", target="node115",
                  start=START, end=END, label="ABCI LtHash storage update (0x3c287d0)",
                  target_body_sha256=row["target_sha256"], evidence=evidence,
                  source_kind="Independent Rust 1.95.0 LtHash update with external DB and XOF boundaries",
                  boundary_basis="Complete node #115 .text FDE and ELF STT_FUNC with matching CFI",
                  relocations=dict(path=evidence, pointer=["record", "relocations"]),
                  source=dict(path=code, encoding="binary", offset=0, length=len(body), body_sha256=sha(body)))
    registry = load()
    hits = [w for w in registry["windows"] if w["target"] == "node115"
            and w["end"] > START and w["start"] < END]
    if args.register:
        require(not hits or hits == [window], "overlap")
        for k, v in files.items():
            (HERE/k).write_bytes(v)
        upsert_windows([window], shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        hit, = hits
        while hit != window and "prior_candidate" in hit:
            hit = hit["prior_candidate"]
        require(hit == window, "registry drift")
        for k, v in files.items():
            require((HERE/k).read_bytes() == v, k)
        require(all(registry["evidence_sha256"][k] == v for k, v in pins.items()), "pins")
    print("PASS", pins)


if __name__ == "__main__":
    main()
