"""RE-006 #3915. Offline status-10 and spot matching caller comparisons."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT).as_posix()
REPLACEMENTS = HERE / "replacements.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from fde_extents import eh_frame_records

REV = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = "59807616e1fa2540724bfbac14d7976d7e4a3860"
RC = ["rustc", "+1.95.0", "--edition=2021"]
RECORD = HERE.parent / "RE-006-i3915-book-event-release/record.rs"
RECORD_HASH = "9b4cc80b98d760be87f0255c7a8ac2e85c5fc0a7e86ca162906d2787872d469b"
RESUME = 0x63F0A50
CLEANUP = 0x64DF4C0
FREE = 0x64DF4A0
ALLOC = 0x64DF480
ERROR = 0x64DF498
COPY = 0x64DF508
PERSONALITY = 0x64EFA28
GROW = 0x64E5A28
OVERFLOW = 0x64DF520
UNWRAP = 0x64DF830
GOT = {FREE: 0x635DE30, CLEANUP: 0x1680CAB, GROW: 0x59630A0, OVERFLOW: 0x1681DA0,
       UNWRAP: 0x1680C10, ALLOC: 0x6355830, ERROR: 0x141E264}
LOCATION = {0x64BC368: (0x4354FC, "core/src/iter/adapters/enumerate.rs", 82, 9),
            0x643A6C0: (0x4354FC, "core/src/iter/adapters/enumerate.rs", 82, 9),
            0x642FBC0: (0x43A956, "alloc/src/collections/btree/navigate.rs", 534, 47),
            0x642E318: (0x43A956, "alloc/src/collections/btree/navigate.rs", 161, 36)}
# Caller start, call VA, following apply, removal and its removal counter.
SWEEPS = {
    0x591A800: (0x54DCA80, 0x54DCC1B, 0x593B2F0, 0x58E36C0, 0x5913680),
    0x591AD20: (0x54DCD30, 0x54DCECB, 0x593A7A0, 0x58E2A80, 0x59138D0),
}
SYSROOT = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(cond, reason):
    if not cond:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pinned(path, h):
    b = path.read_bytes()
    check(sha(b) == h, f"input hash {path.name}")
    return b


def relas(elf, section):
    table = elf.get_section_by_name(".rela" + section.name)
    if table is None:
        return []
    check(elf.get_section(table["sh_info"]).name == section.name and table["sh_type"] == "SHT_RELA",
          "RELA owner")
    syms = elf.get_section(table["sh_link"])
    rows = []
    for r in table.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    return rows


def unwind(elf, name):
    section = elf.get_section_by_name(".eh_frame")
    eh = section.data()
    fields = relas(elf, section)
    pc, = [off for off, k, add, sym in fields if (k, add, sym) == (2, 0, ".text." + name)]
    start = pc-8
    n, delta, initial, extent, aug = struct.unpack_from("<IIIIB", eh, start)
    check((initial, extent, aug) == (0, elf.get_section_by_name(".text." + name).data_size, 4),
          "compiler FDE bounds")
    c = start + 4 - delta
    cie_n, = struct.unpack_from("<I", eh, c)
    lsda = elf.get_section_by_name(".gcc_except_table." + name)
    check((pc+9, 2, 0, lsda.name) in fields and not relas(elf, lsda), "LSDA pointer")
    slot = "DW.ref.rust_eh_personality"
    check(any((c+19, 2, 0, sym) in fields for sym in [slot, ".data." + slot]), "personality pointer")
    check(relas(elf, elf.get_section_by_name(".data." + slot)) == [(0, 1, 0, "rust_eh_personality")],
          "personality binding")
    return eh[c:c+4+cie_n], eh[start:start+4+n], lsda.data()


def collect(objects, name):
    functions, data, roots = {}, {}, []
    for obj in objects:
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "Rust object")
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            idx = sym["st_shndx"]
            if not isinstance(idx, int) or not sym["st_size"]:
                continue
            sec = elf.get_section(idx)
            off, n = sym["st_value"], sym["st_size"]
            kind = sym["st_info"]["type"]
            if kind == "STT_OBJECT" and sym.name.startswith("anon."):
                data[sym.name] = sec.data()[off:off+n], relas(elf, sec)
            if kind != "STT_FUNC":
                continue
            check(off == 0 and sec.data_size == n and sec["sh_flags"] & 4, "complete STT_FUNC")
            key = (obj.name, sec.name) if sym["st_info"]["bind"] == "STB_LOCAL" else sym.name
            functions[key] = sec.data(), relas(elf, sec)
            if sym.name == name:
                check(sec.name == ".text." + name, "root section")
                roots.append((obj.name, unwind(elf, name)))
    (owner, frames), = roots
    raw, rows = functions[name]
    info = {}
    for i, k, _, label in rows:
        if k == 2:
            location, refs = data[label]
            (at, kind, add, path), = refs
            check((at, kind, add) == (0, 1, 0), "source Location pointer")
            source, extra = data[path]
            check(not extra, "path object")
            info[i] = (location, source)
        if (k == 4 and label != "_Unwind_Resume") or (k == 9 and "grow_one" in label):
            helper = functions[(owner, label) if label.startswith(".text.") else label]
            info[i] = helper
            if "user_next" in label:
                (site, typ, add, dest), = helper[1]
                check((site, typ, add) == (1, 4, -4) and helper[0] == b"\xe9" + bytes(4)
                      and "map..Iter" in dest and "4next" in dest, "tree delegate")
                info["tree"] = functions[dest]
    return raw, rows, frames, info


def build(mode, tests):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        work = Path(tmp)
        record = pinned(RECORD, RECORD_HASH).decode()
        # The existing MIT projection expects an allocator crate. Supply the
        # identical prefixed ABI locally and leave its data and Drop code intact.
        (work / "record.rs").write_text(record.replace("#[cfg(not(test))]\nextern crate base;\n", ""), encoding="utf-8")
        for name in ["sweep.rs", "userrows.rs", "jem.rs"]:
            shutil.copyfile(HERE / name, work / name)
        flags = ["--crate-name", "calls"]
        if mode == "inline_tree":
            flags.extend(["--cfg", "inline_tree"])
        source = "sweep.rs"
        if tests:
            subprocess.run(RC + flags + ["--test", source, "-o", "tests"], check=True, cwd=work)
            result = subprocess.check_output(["./tests", "--test-threads=1"], cwd=work, text=True)
            check("7 passed; 0 failed" in result, "host tests")
            print(mode, [s for s in result.splitlines() if s.endswith(" ... ok")])
        flags.extend(["-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pic",
                      "--crate-type=lib", "--emit=obj", "-Ccodegen-units=256",
                      f"--remap-path-prefix={SYSROOT}/lib/rustlib/src/rust=/rustc/{RUST}"])
        subprocess.run(RC + flags + [source], check=True, cwd=work)
        return collect(sorted(work.glob("calls*.o")), "sweep")


class Node:
    def __init__(self):
        self.image = pinned(ROOT / "artifacts/node/115/hl-node", SHA)
        self.elf = ELFFile(io.BytesIO(self.image))
        self.frames = {f["start"]: f for f in eh_frame_records(self.image)[1]}
        rel = self.elf.get_section_by_name(".rela.dyn")
        self.ptr = {r["r_offset"]: r["r_addend"] for r in rel.iter_relocations()
                    if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
        for slot, dest in GOT.items():
            self.read(slot, 8, ".got")
            check(self.ptr.get(slot) == dest and dest in self.frames, "GOT RELATIVE")
        check(self.ptr[PERSONALITY] == 0x5CAD7B0 and self.ptr[PERSONALITY] in self.frames, "personality")
        stub = self.read(RESUME, 6, ".plt")
        check(stub[:2] == b"\xff\x25" and RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64EE178,
              "resume PLT")
        for section, addr, k, name in [(".rela.plt", 0x64EE178, 7, "_Unwind_Resume"),
                                       (".rela.dyn", COPY, 6, "memcpy")]:
            table = self.elf.get_section_by_name(section)
            r, = [r for r in table.iter_relocations() if r["r_offset"] == addr]
            check(r["r_info_type"] == k and r["r_addend"] == 0 and
                  self.elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name == name,
                  "dynamic symbols")

    def read(self, a, n, section=".text"):
        sec = self.elf.get_section_by_name(section)
        off = a - sec["sh_addr"]
        check(0 <= off and off+n <= sec["sh_size"], section)
        pos = sec["sh_offset"]+off
        return self.image[pos:pos+n]

    def body(self, a):
        return self.read(a, self.frames[a]["end"]-a)

    def edge(self, parent, site, dest):
        code = self.body(parent)
        ins, = [line for line in CS.disasm_lite(code, parent) if line[0] == site]
        check(ins[1:] == (5, "call", hex(dest)) and dest in self.frames, "call " + hex(site))
        return dict(parent=parent, site=site, callee=dest, instruction=self.read(site, 5).hex(),
                    callee_end=self.frames[dest]["end"], callee_sha256=sha(self.body(dest)))


def sweep_spec(a):
    owner, site, apply, removal, counter = SWEEPS[a]
    layout = [
        (0x1A9, 4, "9user_next", 0x5135280),
        (0x2C3, 4, "extend_desugared", 0x5B6D440),
        (0x391, 4, "do_reserve_and_handle", 0x5963A10),
        (0x430, 4, "6remove", removal),
        (0x450, 9, "_rjem_sdallocx", FREE),
        (0x484, 9, "8grow_one", GROW),
        (0x4A2, 9, "memcpy", COPY),
        (0x4C2, 2, "anon.", 0x64BC368),
        (0x4C8, 9, "panic_const_add_overflow", OVERFLOW),
        (0x4DA, 4, "record..Record$GT", 0x5947550),
        (0x4E2, 9, "panic_in_cleanup", CLEANUP),
        (0x513, 9, "_rjem_sdallocx", FREE),
        (0x51B, 4, "_Unwind_Resume", RESUME),
    ]
    edges = [(owner, site, a), (owner, site+0x36, apply),
             (removal, removal+0x5B9, counter), (removal, removal+0x9FA, counter),
             (removal, removal+0xB61, 0x5947550),
             (0x5B6D440, 0x5B6D4D3, 0x513DD30),
             (0x5B6D440, 0x5B6D5DF, 0x5963A10),
             (0x5963A10, 0x5963A6F, 0x5963650),
             (0x59630A0, 0x59630D5, 0x5963650)]
    return 1311, layout, edges


def operands(rows):
    return [dict(offset=i, width=4, kind=k, addend=add, symbol=s) for i, k, add, s in rows]


def place(a, n, raw, rows, layout):
    check(len(raw) == n and len(rows) == len(layout), "extent or RELA count")
    result = bytearray(raw)
    for (i, k, add, label), (offset, typ, token, dest) in zip(rows, layout, strict=True):
        check((i, k, add) == (offset, typ, -4) and token in label and raw[i:i+4] == bytes(4),
              f"RELA {i:#x} {label}")
        op = {2: b"\x48\x8d\x3d", 4: b"\xe8", 9: b"\xff\x15"}[typ]
        check(raw[i-len(op):i] == op, "instruction")
        struct.pack_into("<i", result, i, dest+add-a-i)
    return bytes(result)


def locate(node, dest, data):
    va, path, line, column = LOCATION[dest]
    contents, source = data
    expected = f"/rustc/{RUST}/library/{path}".encode()
    check(contents == struct.pack("<QQII", 0, len(expected), line, column) and
          node.read(dest, 24, ".data.rel.ro") == contents and node.ptr[dest] == va and
          node.read(va, len(expected)+1, ".rodata") == source == expected+b"\0", "panic Location")
    return dict(location=dest, pointer=va, source=expected.decode(), line=line, column=column,
                object=contents.hex())


def frames_at(node, f, frames):
    cie, frame, lsda = frames
    check(len(cie) == 32 and cie[19:23] == bytes(4) and frame[8:12] == frame[17:21] == bytes(4),
          "unplaced frame")
    placed = bytearray(frame)
    common = bytearray(cie)
    struct.pack_into("<i", common, 19, PERSONALITY-f["cie"]-19)
    size, = struct.unpack("<I", node.read(f["fde"], 4, ".eh_frame"))
    check(len(frame)-size-4 in (0, 4) and not any(frame[size+4:]), "FDE alignment")
    struct.pack_into("<IIi", placed, 0, size, f["fde"]+4-f["cie"], f["start"]-f["fde"]-8)
    struct.pack_into("<i", placed, 17, f["lsda"]-f["fde"]-17)
    check(node.read(f["cie"], 32, ".eh_frame") == common and
          node.read(f["fde"], size+4, ".eh_frame") == placed[:size+4] and
          node.read(f["lsda"], len(lsda), ".gcc_except_table") == lsda, "linked CIE/FDE/LSDA")
    return dict(f, cie_object=cie.hex(), fde_object=frame.hex(), placed_cie=common.hex(),
                placed_fde=placed[:size+4].hex(), lsda_object=lsda.hex())


def helper(node, dest, fragment, local):
    raw, rows = local
    target = node.body(dest)
    result = dict(label=fragment, destination=dest, source_size=len(raw), target_size=len(target),
                  source_hash=sha(raw), target_hash=sha(target))
    if len(raw) != len(target):
        result["status"] = "extent mismatch"
        return result
    fields = operands(rows)
    check(all(x["kind"] in (2, 4, 9) and x["addend"] == -4 for x in fields), "helper RELAs")
    result.update(relocations=fields, comparison=byte_progress.compare(raw, target, fields),
                  placed=helper_links(node, dest, local))
    return result


def reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def controls(node, a, raw, rows, layout, frames, target):
    n = len(target)
    linked = place(a, n, raw, rows, layout)
    for i in range(n):
        bad = bytearray(target)
        bad[i] ^= 1
        check(linked != bad, "target mutation")
    for j, item in enumerate(rows):
        for field in range(4):
            bad = list(item)
            bad[field] = bad[field]+1 if field != 3 else "wrong"
            reject(place, a, n, raw, rows[:j]+[tuple(bad)]+rows[j+1:], layout)
        wrong = layout.copy()
        dest = wrong[j][3]
        wrong[j] = (*wrong[j][:3], {0x58E36C0: 0x58E2A80, 0x58E2A80: 0x58E36C0}.get(dest, dest+8))
        check(place(a, n, raw, rows, wrong) != target, "destination swap")
    reject(place, a, n, raw[:-1], rows, layout)
    reject(place, a, n, raw, rows[:-1], layout)
    check(place(a+1, n, raw, rows, layout) != target, "shifted root")
    for i in range(3):
        broken = list(frames)
        bad = bytearray(broken[i])
        bad[-1] ^= 1
        broken[i] = bytes(bad)
        reject(frames_at, node, node.frames[a], broken)
    return dict(byte_flips=n, malformed_relas=4*len(rows), wrong_destinations=len(rows),
                truncation=1, missing_rela=1, shifted_va=1, damaged_unwind=3)


def compare(node, mode, build_output, a, offset):
    raw, rows, frames, info = build_output
    n, layout, edges = sweep_spec(a)
    target = node.body(a)
    check(len(target) == n, "FDE extent")
    ins = list(CS.disasm_lite(target, a))
    check(sum(x[1] for x in ins) == n and any(x[2] == "ret" for x in ins), "complete disassembly")
    for site, _, op, dest in ins:
        if op.startswith("j"):
            check(int(dest, 16) in {k[0] for k in ins}, f"branch at {site:#x}")
    expected = {a+i-(1 if k == 4 else 2) for i, k, _, _ in layout if k in (4, 9)}
    check({x[0] for x in ins if x[2] == "call"} == expected, "complete call set")
    relocations = operands(rows)
    stats = byte_progress.compare(raw, target, relocations)
    result = place(a, n, raw, rows, layout)
    check(stats["relocation_qualified"] and result == target, "placed bytes")
    references, locations, helpers = [], [], []
    for i, k, fragment, dest in layout:
        check(a+i+4+struct.unpack_from("<i", target, i)[0] == dest, "target displacement")
        if k == 2:
            locations.append(locate(node, dest, info[i]))
        elif k == 4 and dest != RESUME:
            references.append(node.edge(a, a+i-1, dest))
        if i in info and k != 2:
            helpers.append(helper(node, GOT.get(dest, dest), fragment, info[i]))
    if "tree" in info:
        helpers.append(helper(node, 0x5135280, "outlined Iterator::next", info["tree"]))
    for item in helpers:
        summary = item.get("comparison", {}).get("non_relocation_difference_offsets")
        print(f'  {item["label"]} at {item["destination"]:#x} {item["source_size"]}/{item["target_size"]}',
              "extent mismatch" if summary is None else f"non-field differences {len(summary)}")
    checks = controls(node, a, raw, rows, layout, frames, target)
    frame = frames_at(node, node.frames[a], frames)
    print(hex(a), hex(a+n), len(ins), "instructions", stats["raw_equal_bytes"], "/", n,
          "raw", stats["equal_non_relocation_bytes"], "/", stats["non_relocation_bytes"],
          "outside RELAs", len(result), "placed", len(frames[2]), "LSDA", sum(checks.values()), "controls")
    record = dict(start=a, end=a+n, source_offset=offset, source_body_sha256=sha(raw),
                  mode=mode, frame=frame, comparison=stats, relocations=relocations,
                  destinations=[dest for _, _, _, dest in layout], locations=locations, helpers=helpers,
                  direct=references, related=[node.edge(*e) for e in edges], controls=checks,
                  raw_differences=[(i, raw[i], target[i]) for i in stats["raw_difference_offsets"]],
                  placed_sha256=sha(result))
    title = "Perp book status-10 snapshot, reason-2 cancellation and journal marker"
    window = dict(id=f"node115-fp-orderbook-p03-user-sweep-{a:x}", target="node115", component="orderbook",
                  label=f"{title} (0x{a:x})", start=a, end=a+n, target_body_sha256=sha(target),
                  source_kind="Independent Rust 1.95.0 unplaced compiler section",
                  boundary_basis="Complete node #115 .text FDE, caller and callee edges, whole Rust STT_FUNC, verified RELAs and CIE/FDE/LSDA",
                  source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=offset,
                              length=n, body_sha256=sha(raw)), evidence=PACKET+"/README.md",
                  relocations=dict(path=PACKET+"/records.json"))
    return record, window


def order_kind(node):
    # Follow a removal's row formatter and then its table-indexed kind name.
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    formatter = {i.address: i for i in cs.disasm(node.body(0x58EB9D0), 0x58EB9D0)}
    names = {i.address: i for i in cs.disasm(node.body(0x4497070), 0x4497070)}
    sites = [(0x58E36C0, 0x58E3E2E, 0x58EB9D0), (0x58E2A80, 0x58E31EE, 0x58EB9D0)]
    edges = [node.edge(*s) for s in sites]
    def ip(ins, va):
        check(ins.address + ins.size + ins.disp == va, "RIP-relative data")
    def op(ins, name, args):
        check((ins.mnemonic, ins.op_str) == (name, args), (hex(ins.address), ins.mnemonic, ins.op_str))
    op(formatter[0x58EBA12], "mov", "rax, qword ptr [rdx + 0x68]")
    op(formatter[0x58EBA16], "mov", "qword ptr [rsp + 0x28], rax")
    op(formatter[0x58EBC76], "mov", "rsi, qword ptr [rsp + 0x28]")
    check(formatter[0x58EBC80].mnemonic == "call" and node.ptr[0x64E5A58] == 0x4497070,
          "kind constructor")
    ip(formatter[0x58EBC80], 0x64E5A58)
    table = 0x7CF5B0
    ip(names[0x4497077], table)
    op(names[0x449707E], "movsxd", "rcx, dword ptr [rax + rsi*4]")
    op(names[0x4497082], "add", "rcx, rax")
    op(names[0x4497085], "jmp", "rcx")
    offsets = struct.unpack("<11i", node.read(table, 44, ".rodata"))
    check(table+offsets[10] == 0x449722B and table+offsets[9] != 0x449722B, "kind 10")
    op(names[0x449722B], "mov", "r14d, 0x14")
    ip(names[0x4497241], 0x7D28D6)
    op(names[0x4497248], "movups", "xmmword ptr [rax], xmm0")
    op(names[0x449724B], "mov", "dword ptr [rax + 0x10], 0x74656b72")
    label = node.read(0x7D28D6, 16, ".rodata") + names[0x449724B].bytes[-4:]
    check(label == b"Trailing Stop Market", "table label")
    return dict(removal_edges=edges, formatter=0x58EB9D0, field=0x68, slot=0x64E5A58,
                constructor=0x4497070, jump_table=table, entry=10, arm=table+offsets[10],
                text=label.decode())


def helper_links(node, dest, body):
    # The two growth helpers and nested user selection also match their own
    # displacement layouts. These checks do not add new windows.
    layouts = {
        0x233C470: [(148, 4, "order_next", 0x2389D20),
                    (416, 4, "do_reserve_and_handle", 0x231E050)],
        0x231E050: [(19, 9, "handle_error", ERROR), (96, 4, "finish_grow", 0x231DC90),
                    (138, 9, "handle_error", ERROR)],
        0x5B6D440: [(148, 4, "order_next", 0x513DD30),
                    (416, 4, "do_reserve_and_handle", 0x5963A10)],
        0x5963A10: [(19, 9, "handle_error", ERROR), (96, 4, "finish_grow", 0x5963650),
                    (138, 9, "handle_error", ERROR)],
        0x59630A0: [(54, 4, "finish_grow", 0x5963650), (96, 9, "handle_error", ERROR)],
    }
    if dest not in layouts:
        return None
    layout = layouts[dest]
    raw, rows = body
    linked = place(dest, len(raw), raw, rows, layout)
    check(linked == node.body(dest), "helper placement")
    return dict(sha256=sha(linked), destinations=[row[3] for row in layout])


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--write", action="store_true")
    opts = args.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    check(RUST in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print("RE-006 #3915", HERE.name, "node #115", SHA, "base", REV)
    print("python3 -B", PACKET+"/compare.py", "--write" if opts.write else "(check mode)")
    print(version, "Python", sys.version.split()[0], "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    node = Node()
    records, windows, bodies = [], [], bytearray()
    for mode, targets in [("sweep", SWEEPS)]:
        obj = build(mode, True)
        check(build(mode, False) == obj, "build reproducibility")
        print("two clean builds agree", mode, len(obj[0]), sha(obj[0]))
        for a in targets:
            record, entry = compare(node, mode, obj, a, len(bodies))
            entry["relocations"]["pointer"] = ["records", len(records), "relocations"]
            records.append(record)
            windows.append(entry)
        bodies.extend(obj[0])
    report = dict(target=SHA, base=REV, got={hex(k): hex(v) for k, v in GOT.items()},
                  resume=RESUME, personality=PERSONALITY, order_kind=order_kind(node), records=records)

    def encode(item):
        return (json.dumps(item, indent=1)+"\n").encode()

    for dest, data in [(HERE/"bodies.bin", bodies), (HERE/"records.json", encode(report)),
                       (REPLACEMENTS, encode(dict(schema_version=1, windows=windows)))]:
        if opts.write:
            dest.write_bytes(data)
        check(dest.read_bytes() == data, dest.name + " changed")
    print("Compared", len(records), "whole functions", sum(w["source"]["length"] for w in windows),
          "bytes, no gate claim")


if __name__ == "__main__":
    main()
