"""RE-006 #3915. Full reason-12 sweeps. Only Rust fixture binaries execute."""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
RUST = "59807616e1fa2540724bfbac14d7976d7e4a3860"
MAP = "92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2"
OLD = HERE.parent / "RE-006-node115-orderbook-p03-user-sweep-58f9f90"
PRIOR = HERE.parent / "RE-006-i3915-user-snapshot-sweeps"
# Cancel -> selector and unlink. The unlink argument is copied or shared.
LINKS = {
    0x58F40F0: (0x5913270, 0x22D, 0x58E1F40),
    0x58F43E0: (0x59130B0, 0x218, 0x58E2A80),
    0x58F46B0: (0x5913270, 0x22D, 0x58E1400),
    0x58F49A0: (0x59130B0, 0x218, 0x58E36C0),
}
RESUME, FREE, PANIC = 0x63F0A50, 0x64DF4A0, 0x64DF4C0
LOCATION, FILE = 0x64A3EB8, 0x4449E9
GOT = {FREE: 0x635DE30, 0x64DF830: 0x1680C10, PANIC: 0x1680CAB}
PERSONALITY = 0x64EFA28
SIZE = 775


def check(condition, msg):
    if not condition:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, str(path))
    return data


# Reuse the MIT packet's CIE/FDE extraction, operand placement and negative
# comparison. In particular, the 28 displaced stack bytes are never masked.
pinned(PRIOR / "verify.py", "2456689b3218fc011e6d6e0faddb27d46b6f3a691d8f639724aef23bc1fb3bfc")
spec = importlib.util.spec_from_file_location("snapshot", PRIOR / "verify.py")
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)
check(snapshot.SHA == SHA, "snapshot target")


def relas(elf, section, index):
    table = elf.get_section_by_name(".rela" + section.name)
    if table is None:
        return []
    check(table["sh_info"] == index and table["sh_type"] == "SHT_RELA", "wrong RELA owner")
    symbols = elf.get_section(table["sh_link"])
    rows = []
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    return rows


def collect(tmp):
    functions, data = {}, {}
    frames = []
    for obj in sorted(tmp.glob("*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            idx = sym["st_shndx"]
            if not isinstance(idx, int) or not sym["st_size"]:
                continue
            sec = elf.get_section(idx)
            start, n = sym["st_value"], sym["st_size"]
            if sym["st_info"]["type"] == "STT_OBJECT" and sym.name.startswith("anon."):
                data[sym.name] = sec.data()[start:start+n], relas(elf, sec, idx)
            if sym["st_info"]["type"] != "STT_FUNC":
                continue
            check(start == 0 and n == sec.data_size and sec["sh_flags"] & 4, "whole STT_FUNC")
            functions[sym.name] = functions[sec.name] = sec.data(), relas(elf, sec, idx)
            if sym.name == "sweep":
                check(sec.name == ".text.sweep" and n == SIZE, "sweep extent")
                frames.append(snapshot.unwind(elf, idx))
    frame, = frames
    raw, fields = functions["sweep"]
    location, refs = data[fields[7][3]]
    (i, kind, add, path_label), = refs
    check((i, kind, add) == (0, 1, 0), "Location path R_X86_64_64")
    path, path_refs = data[path_label]
    check(not path_refs, "static filename")
    helpers = [functions[name] for _, typ, _, name in fields if typ == 4 and name != "_Unwind_Resume"]
    return raw, fields, frame, helpers, (location, refs, path)


def stack_trace(log):
    before, after = log.split("# *** IR Dump After Merge disjoint stack slots")
    parts = []
    for part in (before, after):
        lines = part.split("Frame Objects:\n")[1].split("save/restore points:")[0]
        parts.append(lines.strip().splitlines())
    starts = [int(i) for i in re.findall(r"LIFETIME_START %stack\.(\d+)", before)]
    ends = [int(i) for i in re.findall(r"LIFETIME_END %stack\.(\d+)", before)]
    return dict(before=parts[0], after=parts[1], starts=starts, ends=ends)


def build(mode, tests=False):
    source = (HERE / "sweep.rs").read_text(encoding="utf-8")
    if mode == "chained":
        old = "let users = snapshot.iter();\n    users.for_each"
        check(source.count(old) == 1, "control source")
        source = source.replace(old, "snapshot.iter().for_each")
    with tempfile.TemporaryDirectory() as dirname:
        tmp = Path(dirname)
        (tmp / "sweep.rs").write_text(source, encoding="utf-8")
        (tmp / "l1_map.rs").write_bytes(pinned(ROOT / "src/node115-base/src/l1_map.rs", MAP))
        cmd = ["rustc", "+1.95.0", "--edition", "2024"]
        if mode == "copied":
            cmd.extend(["--cfg", "copied"])
        if tests:
            subprocess.run(cmd + ["--test", "sweep.rs", "-o", "tests"], cwd=tmp, check=True)
            result = subprocess.check_output(["./tests", "--test-threads=1"], cwd=tmp, text=True)
            check("7 passed; 0 failed" in result, "Rust tests")
            print(mode, "tests", [s for s in result.splitlines() if s.endswith(" ... ok")])
        sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
        flags = ["--crate-type", "rlib", "-Ccodegen-units=256", "-Copt-level=3",
                 "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Csave-temps",
                 "-Cllvm-args=-inline-threshold=190", "-Cllvm-args=-print-before=stack-coloring",
                 "-Cllvm-args=-print-after=stack-coloring", "-Cllvm-args=-filter-print-funcs=sweep",
                 f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{RUST}"]
        run = subprocess.run(cmd + flags + ["sweep.rs"], cwd=tmp, check=True, text=True,
                             stderr=subprocess.PIPE)
        return (*collect(tmp), stack_trace(run.stderr))


def operands(rows):
    return [dict(offset=i, kind=k, width=4, addend=add, symbol=s) for i, k, add, s in rows]


def bindings(case):
    _, _, cancel, tree, ring, td, dd, glue = case
    return [(0x5A, 4, "clone_subtree", tree), (0x70, 4, "VecDeque", ring),
            (0x224, 4, "4next", 0x5135280), (0x254, 4, "6cancel", cancel),
            (0x27C, 4, "BTreeMap", td), (0x288, 4, "VecDeque", dd),
            (0x2A3, 9, "_rjem_sdallocx", FREE), (0x2BC, 2, "anon.", LOCATION),
            (0x2C2, 9, "unwrap_failed", 0x64DF830), (0x2E0, 9, "_rjem_sdallocx", FREE),
            (0x2E8, 4, "_Unwind_Resume", RESUME), (0x2F5, 4, "drop_in_place", glue),
            (0x2FD, 4, "_Unwind_Resume", RESUME), (0x303, 9, "panic_in_cleanup", PANIC)]


def qualify(raw, rows, start, layout, target):
    placed = snapshot.place(raw, rows, start, layout)
    check(placed == target, "placed .text")
    for i, _, _, dest in layout:
        check(start + i + 4 + struct.unpack_from("<i", target, i)[0] == dest, "binding")
    return placed


def reject(f, *args):
    try:
        f(*args)
    except ValueError:
        return
    raise ValueError("accepted corrupt " + f.__name__)


def flipped(data, offset):
    stale = bytearray(data)
    stale[offset] ^= 1
    return bytes(stale)


def controls(raw, rows, start, layout, target):
    for off in range(SIZE):
        reject(qualify, raw, rows, start, layout, flipped(target, off))
    for n, (off, kind, name, dest) in enumerate(layout):
        wrong = layout.copy()
        wrong[n] = (off, kind, name, dest + 8)
        reject(qualify, raw, rows, start, wrong, target)
        for ix, value in [(0, off+1), (1, 9 if kind != 9 else 4), (2, 0), (3, "wrong_symbol")]:
            bad = list(rows[n])
            bad[ix] = value
            wrong = rows.copy()
            wrong[n] = tuple(bad)
            reject(qualify, raw, wrong, start, layout, target)
    reject(qualify, raw[:-1], rows, start, layout, target)
    reject(qualify, raw, rows[:-1], start, layout, target)
    reject(qualify, raw, rows, start+1, layout, target)
    for sibling in LINKS:
        if sibling != layout[3][3]:
            wrong = layout.copy()
            wrong[3] = (*layout[3][:3], sibling)
            reject(qualify, raw, rows, start, wrong, target)
    return dict(byte_flips=SIZE, wrong_destinations=len(layout), rela_mutations=4*len(layout),
                truncation=1, missing=1, shifted_va=1, sibling_swaps=3)


class Node:
    def __init__(self):
        self.image = pinned(ROOT / snapshot.NODE, SHA)
        self.elf = ELFFile(io.BytesIO(self.image))
        self.fdes = {r["start"]: r for r in fde_extents.eh_frame_records(self.image)[1]}
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        dyn = self.elf.get_section_by_name(".rela.dyn")
        self.pointers = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations()
                         if r["r_info_type"] == 8 and r["r_info_sym"] == 0}

    def read(self, a, n, section=".text"):
        sec = self.elf.get_section_by_name(section)
        off = a - sec["sh_addr"]
        check(0 <= off and off + n <= sec["sh_size"], section)
        pos = sec["sh_offset"] + off
        return self.image[pos:pos+n]

    def body(self, a):
        return self.read(a, self.fdes[a]["end"] - a)

    def call(self, parent, site, dest):
        code = self.body(parent)
        row, = [ins for ins in self.cs.disasm_lite(code, parent) if ins[0] == site]
        check(row[1:] == (5, "call", hex(dest)) and dest in self.fdes, "wrong direct edge")
        return dict(parent=parent, site=site, instruction=self.read(site, 5).hex(), callee=dest,
                    callee_end=self.fdes[dest]["end"], callee_sha256=sha(self.body(dest)))

    def dispatch(self, a, case):
        owner, site, cancel, *_ = case
        selector, unlink_offset, unlink = LINKS[cancel]
        return [self.call(owner, site, a), self.call(a, a+0x253, cancel),
                self.call(cancel, cancel+0x171, selector), self.call(cancel, cancel+unlink_offset, unlink)]

    def dynamic(self):
        for slot, dest in GOT.items():
            self.read(slot, 8, ".got")
            check(self.pointers[slot] == dest and dest in self.fdes, "GOT RELATIVE")
        check(self.pointers[PERSONALITY] == 0x5CAD7B0 and 0x5CAD7B0 in self.fdes, "personality")
        stub = self.read(RESUME, 6, ".plt")
        slot = RESUME + 6 + struct.unpack_from("<i", stub, 2)[0]
        table = self.elf.get_section_by_name(".rela.plt")
        jump, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
        sym = self.elf.get_section(table["sh_link"]).get_symbol(jump["r_info_sym"])
        check(stub[:2] == b"\xff\x25" and slot == 0x64EE178 and jump["r_info_type"] == 7
              and sym.name == "_Unwind_Resume", "PLT JUMP_SLOT")
        return dict(got=GOT, personality=[PERSONALITY, self.pointers[PERSONALITY]],
                    plt=[RESUME, stub.hex(), slot, sym.name])

    def decode(self, a, layout):
        insns = list(self.cs.disasm(self.body(a), a))
        check(len(insns) == 185 and insns[-1].address + insns[-1].size == a+SIZE, "decode")
        sites = {}
        for ins in insns:
            rel = ins.address - a
            if ins.mnemonic == "call" and ins.imm_size == 4:
                sites[rel+ins.imm_offset] = (4, ins.operands[0].imm)
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    check(ins.mnemonic in ("lea", "call") and ins.disp_size == 4, "RIP instruction")
                    sites[rel+ins.disp_offset] = (2 if ins.mnemonic == "lea" else 9,
                                                ins.address+ins.size+op.mem.disp)
        check(sites == {i: (kind, dest) for i, kind, _, dest in layout}, "decoded operands")
        return sites

    def panic_location(self, location, path, dest):
        check(location == self.read(LOCATION, 24, ".data.rel.ro") and
              struct.unpack("<QQII", location) == (0, 90, 306, 46), "panic Location")
        check(self.pointers[LOCATION] == dest and
              path == self.read(dest, 91, ".rodata") and path.endswith(b"btree/map.rs\x00"), "panic path")

    def unwind(self, a, frame):
        f = self.fdes[a]
        cie, fde, lsda = (bytearray(b) for b in frame)
        struct.pack_into("<i", cie, 19, PERSONALITY - f["cie"] - 19)
        struct.pack_into("<Ii", fde, 4, f["fde"]+4-f["cie"], a-f["fde"]-8)
        struct.pack_into("<i", fde, 17, f["lsda"]-f["fde"]-17)
        check(cie == self.read(f["cie"], 32, ".eh_frame")
              and fde == self.read(f["fde"], 84, ".eh_frame")
              and lsda == self.read(f["lsda"], 52, ".gcc_except_table"), "unwind bytes")
        return dict(fde=f, cie=cie.hex(), frame=fde.hex(), lsda=lsda.hex())

    def helpers(self, case, fields, local):
        # Tree drop, deque drop and the cleanup edge have matching emitted
        # helpers. Follow their distinct row/value drops without crediting them.
        _, _, cancel, tc, dc, td, dd, glue = case
        v, guard, row, slice_drop = ((0x51C79A0, 0x51BE210, 0x57D71E0, 0x57DE1E0)
                                     if dc == 0x5844A20 else (0x51C7930, 0x51BE1B0, 0x57D7130, 0x57DE170))
        drops = {
            td: (0x51E27A0, v, 0x51E27A0, guard, RESUME, PANIC),
            dd: (row, row, row, PANIC, row, slice_drop, RESUME, PANIC, PANIC),
            glue: (td, dd, FREE, FREE, RESUME),
        }
        check([r[3] for r in local[-1][1][:2]] == [r[3] for r in fields[4:6]], "cleanup bindings")
        results = []
        for addr, (raw, rows) in zip((tc, dc, 0x5135280, cancel, td, dd, glue), local, strict=True):
            target = self.body(addr)
            row = dict(start=addr, target_length=len(target), target_sha256=sha(target),
                       source_length=len(raw), source_sha256=sha(raw))
            if addr in drops:
                placed = bytearray(raw)
                for (i, kind, add, sym), dest in zip(rows, drops[addr], strict=True):
                    check(add == -4 and raw[i:i+4] == bytes(4), "drop relocation")
                    if kind == 4:
                        check(raw[i-1] in (0xE8, 0xE9) and (dest in self.fdes or dest == RESUME)
                              and (sym == "_Unwind_Resume") == (dest == RESUME), "drop call")
                    else:
                        check(kind == 9 and raw[i-2:i] in (b"\xff\x15", b"\xff\x25")
                              and ((dest == PANIC and "panic_in_cleanup" in sym)
                                   or (dest == FREE and sym == "_rjem_sdallocx")), "drop GOT")
                    struct.pack_into("<i", placed, i, dest+add-addr-i)
                check(placed == target, "placed drop")
                row.update(destinations=drops[addr], placed_sha256=sha(placed), relocations=operands(rows))
            else:
                check(len(raw) != len(target), "review helper extent")
            results.append(row)
        return results


def history(start, target, control, index, layout):
    old = pinned(OLD / "bodies.bin", "6aca6934a68314de97dcbefdcf97889ec25ff6ed5bea6edd0c99debabec25009")
    raw = pinned(OLD / "compiled.json", "b224ff0378cb10163096c296b1d2d3ac0f5782b19c2072767b223e41ea26ac4e")
    record = json.loads(raw)["records"][index]
    before = byte_progress.compare(old, target, record["relocations"])
    check(record["start"] == start and before == record["comparison"]
          and len(before["non_relocation_difference_offsets"]) == 51, "initial result")
    chained, fields = control[:2]
    prior = pinned(PRIOR / "raw.bin", "8871ee4b927a17902a7d175e6f3c9abeb147ff11e3cc1246b6f552f51e4036c2")
    check(chained == prior, "unbound iterator regression")
    delta = snapshot.compare(snapshot.place(chained, fields, start, layout), target)
    check(len(delta) == 28, "unbound stack offsets")
    reject(qualify, chained, fields, start, layout, target)
    return dict(original_non_relocation_differences=before["non_relocation_difference_offsets"],
                chained_non_relocation_differences=delta)


def entry(r, index):
    a = r["start"]
    return dict(id=f"node115-fp-orderbook-p03-user-sweep-{a:x}", component="orderbook",
                target="node115", start=a, end=r["end"],
                label=f"Book user map snapshot and reason-12 cancellation ({a:#x})",
                source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
                boundary_basis="Whole node #115 .text FDE and rustc 1.95.0 STT_FUNC, caller and 14 verified RELAs",
                evidence=PREFIX+"/records.json",
                source=dict(path=PREFIX+"/bodies.bin", encoding="binary", offset=0, length=SIZE,
                            body_sha256=r["source_body_sha256"]),
                relocations=dict(path=PREFIX+"/records.json", pointer=["records", index, "relocations"]))


def registry(entries, before):
    # No writes. The coordinator replaces the original four rows in place.
    live = byte_progress.load_registry(ROOT)
    for e in entries:
        hits = [w for w in live["windows"] if w["id"] == e["id"] or
                (w["target"] == "node115" and w["start"] < e["end"] and e["start"] < w["end"])]
        check(len(hits) == 1, "overlap or duplicate " + e["id"])
        w, = hits
        if before:
            check(all(w[k] == e[k] for k in ("id", "component", "start", "end", "target", "target_body_sha256"))
                  and w["source"]["path"] == (OLD / "bodies.bin").relative_to(ROOT).as_posix()
                  and w["source"]["body_sha256"] == sha((OLD / "bodies.bin").read_bytes()), "old row")
        else:
            check(w == e, "replacement row")
        for path in [w["source"]["path"], w["evidence"], w["relocations"]["path"]]:
            check(live["evidence_sha256"][path] == sha((ROOT / path).read_bytes()), "registry digest")
    print("registry: one pinned row at each start, no overlap")


def encode(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="emit packet files only")
    parser.add_argument("--before", action="store_true", help="expect original registry rows")
    args = parser.parse_args()
    print(HERE.name, "Linux x86-64 node #115", SHA, "base", BASE)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    check(RUST in version and "host: x86_64-unknown-linux-gnu" in version, "rustc")
    print(version.strip())
    node = Node()
    report = dict(target_sha256=SHA, base=BASE, map_sha256=MAP, source_sha256=sha((HERE/"sweep.rs").read_bytes()),
                  dynamic=node.dynamic(), records=[])
    builds = {}
    for mode in ("copied", "borrowed"):
        candidate = build(mode, tests=True)
        check(candidate == build(mode), mode+" rebuild")
        builds[mode] = candidate
        print(mode, "two clean builds stable", len(candidate[0]), sha(candidate[0]), "RELA", len(candidate[1]))
    control = build("chained")
    payload, _, _, _, loc, trace = builds["copied"]
    check(payload == builds["borrowed"][0] and trace == builds["borrowed"][5], "same code")
    check(loc == builds["borrowed"][4], "same Location")
    check(3 not in trace["starts"] and 3 in control[5]["starts"], "iterator lifetime marker")
    check(trace["after"][4].strip() == "fi#4: dead" and
          control[5]["after"][1].strip() == "fi#1: dead", "stack sharing")
    report["stack"] = dict(named=trace, chained=control[5], chained_sha256=sha(control[0]))
    location, refs, path = loc
    node.panic_location(location, path, FILE)
    reject(node.panic_location, flipped(location, 16), path, FILE)
    reject(node.panic_location, location, flipped(path, 0), FILE)
    reject(node.panic_location, location, path, FILE+1)
    report["location"] = dict(va=LOCATION, raw=location.hex(), refs=refs, path_va=FILE,
                              path=path.decode("ascii"), controls=3)
    print("panic Location 24 B and filename 91 B including terminator, 3 controls")
    for index, (start, case) in enumerate(snapshot.CASES.items()):
        layout = bindings(case)
        mode = "copied" if LINKS[case[2]][1] == 0x22D else "borrowed"
        raw, fields, frame, local = builds[mode][:4]
        target = node.body(start)
        placement = qualify(raw, fields, start, layout, target)
        stats = byte_progress.compare(raw, target, operands(fields))
        check(stats["relocation_qualified"] and stats["non_relocation_bytes"] == 719
              and stats["raw_equal_bytes"] == 727, "measurement")
        changes = [[i, raw[i], target[i]] for i in stats["raw_difference_offsets"]]
        proof = node.unwind(start, frame)
        for k in range(3):
            bad = list(frame)
            bad[k] = flipped(frame[k], 0)
            reject(node.unwind, start, bad)
        negative = history(start, target, control, index, layout)
        counts = controls(raw, fields, start, layout, target)
        counts.update(unwind=3, chained=1)
        report["records"].append(dict(
            start=start, end=start+SIZE, mode=mode, source_offset=0, source_body_sha256=sha(raw),
            source_length=SIZE, target_body_sha256=sha(target), placed_sha256=sha(placement),
            relocations=operands(fields), decoded=node.decode(start, layout),
            comparison=stats, raw_changes=changes, before=negative, controls=counts,
            call_path=node.dispatch(start, case), unwind=proof,
            compiler_unwind=[x.hex() for x in frame], helpers=node.helpers(case, fields, local)))
        print(hex(start), mode, "outside RELA deltas 51 -> 28 -> 0", "raw", stats["raw_equal_bytes"],
              "placed", len(placement), "controls", sum(counts.values()), "sha256", sha(target))
    totals = byte_progress.summarize([r["comparison"] for r in report["records"]])
    report["totals"] = totals
    print("totals", totals)
    replacements = [entry(r, i) for i, r in enumerate(report["records"])]
    outputs = {"bodies.bin": payload, "records.json": encode(report),
               "replacements.json": encode(dict(schema_version=1, windows=replacements))}
    for name, data in outputs.items():
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)
        print(name, sha(data))
    registry(replacements, args.before)


if __name__ == "__main__":
    main()
