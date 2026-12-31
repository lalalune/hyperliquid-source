#!/usr/bin/env python3
"""Offline proof for the RE-008 signing writer edges, node #115 ELF VAs."""
import re
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "--crate-name", "cs_bincode_enc", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=1", "-Cllvm-args=-inline-cold-callsite-threshold=90"]
_SYSROOT = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
_COMMIT = re.search(r"commit-hash: (\S+)", subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True))[1]
# With rust-src installed rustc names inlined std code by its local path; map it back to the /rustc/<commit> name of #115.
REMAP = f"--remap-path-prefix={_SYSROOT}/lib/rustlib/src/rust=/rustc/{_COMMIT}"
SOURCE = "z_forks/bincode-fork/src/enc/write.rs"
LIB = ["--crate-type=rlib", "-Crelocation-model=pie", "-Clto=off", "--emit=obj",
       "-o", "writers.o", SOURCE]
THIN = ["--crate-type=bin", "-Clto=thin", "-Csave-temps", "--out-dir", "thin", "roots.rs"]
# These are the observed direct edges, in instruction order. Two deque
# specializations per sink have one common source implementation.
VA = dict(signature=0x59681d0, ring=0x5827e70, inner_ring=0x5826dc0,
          ring_size=0x5826c70, inner_ring_size=0x5826b20, word=0x5821f30,
          tree_size=0x5200190, set_size=0x542d860, tree=0x51ff790, keys=0x542d2c0,
          peer=0x5b5b360, status=0x5b561e0, status_size=0x5b56070, snapshot_size=0x5b5c1c0,
          snapshot=0x4e05ad0, inner=0x59cdf40, pair=0x4e057e0, pair_size=0x4e059d0,
          compact=0x5822910, compact_size=0x5822b90, word_size=0x58220e0,
          address=0x58221e0, address_size=0x58223a0, reserve=0x5963a10,
          overflow=0x64df520, unwrap=0x64df830, add_site=0x64b0ef0,
          ascend_site=0x64a3718, next_site=0x64a2068)
SLOTS = {0x64df520: 0x1681da0, 0x64df830: 0x1680c10, 0x64df498: 0x141e264}
SLOTS.update({0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0, 0x64df480: 0x6355830})
NAV = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
LOCATIONS = {"add_site": (SOURCE, 78, 9, 0x439c31),
             "ascend_site": (NAV, 534, 47, 0x43a956), "next_site": (NAV, 161, 36, 0x43a956)}
OVERFLOW = "add_site overflow"
BTREE = "ascend_site unwrap next_site unwrap"
# Logical name -> emitted symbol identifier, source section length, ordered symbols.
GRAPH = {
    "signature": ("SignatureView", 354, "compact " * 8 + "reserve"),
    "ring": ("VecDeque", 385, "compact compact reserve"),
    "inner_ring": ("VecDeque", 385, "compact compact reserve"),
    "ring_size": ("VecDeque", 335, "compact_size compact_size " + OVERFLOW),
    "inner_ring_size": ("VecDeque", 335, "compact_size compact_size " + OVERFLOW),
    "word": ("6word32", 422, "reserve " * 5),
    "tree_size": ("BTreeMap", 743, "compact_size address_size compact_size " + BTREE),
    "set_size": ("BTreeSet", 658, "compact_size " + BTREE + " " + OVERFLOW),
    "tree": ("BTreeMap", 763, "compact address compact " + BTREE),
    "keys": ("BTreeSet", 703, "compact address " + BTREE),
    "peer": ("..Peer$", 175, "address address word compact"),
    "status": ("..Status$", 311, "address compact word compact compact snapshot"),
    "status_size": ("12count_status", 363, "address_size compact_size word_size compact_size compact_size snapshot_size " + OVERFLOW),
    "snapshot_size": ("14count_snapshot", 259, "pair_size set_size tree_size ring_size " + OVERFLOW),
    "snapshot": ("..Option$", 317, "inner tree ring reserve reserve"),
    "inner": ("SnapshotInner", 250, "pair keys reserve reserve"),
    "pair": ("..Option$", 343, "tree inner_ring keys reserve reserve"),
    "pair_size": ("..Option$", 242, "tree_size inner_ring_size set_size " + OVERFLOW),
    "compact": ("7compact", 640, "reserve " * 7),
    "compact_size": ("7compact", 180, OVERFLOW),
    "word_size": ("6word32", 119, OVERFLOW),
    "address": ("7address", 118, "reserve"),
    "address_size": ("7address", 43, OVERFLOW),
}
UNEVEN = {"tree", "tree_size", "keys", "set_size"}
REGISTER = {"signature", "ring", "inner_ring", "ring_size", "inner_ring_size",
            "word", "tree_size", "set_size"}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Object:
    """Resolve ELF64 RELA entries through their referenced symbol or section."""
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01" and data[16:20] == b"\1\0>\0", "object format")
        base, = struct.unpack_from("<Q", data, 40)
        step, count, names = struct.unpack_from("<HHH", data, 58)
        self.h = [struct.unpack_from("<IIQQQQIIQQ", data, base+i*step) for i in range(count)]
        self.names = [self.string(names, h[0]) for h in self.h]
        self.idx = {name: i for i, name in enumerate(self.names)}
        sym = self.h[self.idx[".symtab"]]
        self.syms = []
        for off in range(sym[4], sym[4]+sym[5], sym[9]):
            name, typ, _, ndx, val, size = struct.unpack_from("<IBBHQQ", data, off)
            self.syms.append((self.string(sym[6], name), typ & 15, ndx, val, size))

    def string(self, index, off):
        pos = self.h[index][4]+off
        return self.data[pos:self.data.index(0, pos)].decode()

    def body(self, index):
        h = self.h[index]
        return self.data[h[4]:h[4]+h[5]]

    def function(self, token, size):
        matches = [(name, i) for name, kind, i, value, n in self.syms
                   if kind == 2 and token in name and n == size and value == 0
                   and self.names[i].startswith(".text.") and self.h[i][5] == size]
        check(len(matches) == 1, (token, size, matches))
        return matches[0]

    def relocs(self, index):
        ri = self.idx[".rela"+self.names[index]]
        check(self.h[ri][7] == index and self.h[ri][6] == self.idx[".symtab"], "RELA owner")
        for off, info, add in struct.iter_unpack("<QQq", self.body(ri)):
            name, _, ndx, val, _ = self.syms[info >> 32]
            yield off, info & 0xffffffff, add, name or self.names[ndx], ndx, val


class Target:
    def __init__(self):
        self.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(sha(self.image) == SHA, "node #115 SHA-256")
        self.sections = {s["name"]: s for s in sections(self.image)}
        self.ends = {f["start"]: f["end"] for f in eh_frame_records(self.image)[1]}
        s = self.sections[".rela.dyn"]
        self.relative = {va: dst for va, info, dst in struct.iter_unpack(
            "<QQq", self.image[s["offset"]:s["offset"]+s["size"]]) if info == 8}
        for slot, dest in SLOTS.items():
            check(self.relative[slot] == dest and dest in self.ends, f"slot {slot:#x}")

    def read(self, section, va, n):
        s = self.sections[section]
        delta = va - s["address"]
        check(0 <= delta <= s["size"] - n, hex(va))
        p = s["offset"]+delta
        return self.image[p:p+n]

    def body(self, va):
        return self.read(".text", va, self.ends[va]-va)


def location(obj, index, target, label):
    path, line, col, addr = LOCATIONS[label]
    literal = path.encode()
    site = VA[label]
    record = obj.body(index)
    (off, kind, add, _, section, val), = obj.relocs(index)
    check((off, kind) == (0, 1), "Location source pointer")
    string = obj.body(section)[val+add:val+add+len(literal)]
    check(string == target.read(".rodata", addr, len(literal)) == literal, "Location path")
    check(record == struct.pack("<QQII", 0, len(literal), line, col), "Location coordinates")
    check(target.relative[site] == addr, "Location relative pointer")
    raw = target.read(".data.rel.ro", site, 24)
    check(raw[8:] == record[8:] and int.from_bytes(raw[:8], "little") in (0, addr), "Location fields")
    return dict(va=site, path=path, line=line, column=col, source_hex=record.hex(), target_hex=raw.hex(),
                string_va=addr, source_rela=[off, kind, add], target_rela=[site, 8, addr])


def build(path):
    dest = path / SOURCE
    dest.parent.mkdir(parents=True)
    shutil.copyfile(HERE / "write.rs", dest)
    shutil.copyfile(HERE / "roots.rs", path / "roots.rs")
    (path / "thin").mkdir()
    for args in (LIB, THIN):
        subprocess.run(FLAGS+[REMAP]+args, cwd=path, check=True)
    file, = (path / "thin").glob("cs_bincode_enc.cs_bincode_enc.*.o")
    return (path / "writers.o").read_bytes(), file.read_bytes()


def relocate(code, start, sites):
    # Only the object's actual four-byte PC-relative operands are written.
    linked = bytearray(code)
    for r in sites:
        off = r["offset"]
        prefix = {4: b"\xe8", 2: b"\x48\x8d\x3d", 9: b"\xff\x15"}[r["type"]]
        check(code[:off].endswith(prefix) and code[off:off+4] == bytes(4), "operand shape")
        struct.pack_into("<i", linked, off, r["destination"]+r["addend"]-(start+off))
    return bytes(linked)


def bindings(obj, index, label, target, data):
    out = []
    for dep, (off, typ, add, sym, section, value) in zip(
            GRAPH[label][2].split(), obj.relocs(index), strict=True):
        check(add == -4 and value == 0, "noncanonical addend or sub-symbol")
        if dep in LOCATIONS:
            check(typ == 2, "Location reference")
            site = location(obj, section, target, dep)
            if dep not in data:
                # Change just the relative pointer while preserving the text
                # instruction and the entire line/column record.
                va = site["va"]
                target.relative[va] += 1
                try:
                    location(obj, section, target, dep)
                except ValueError as exc:
                    check(str(exc) == "Location relative pointer", "pointer control")
                else:
                    raise ValueError("corrupt relative pointer accepted")
                finally:
                    target.relative[va] -= 1
            data[dep] = site
        elif dep in ("overflow", "unwrap"):
            token = "panic_const_add_overflow" if dep == "overflow" else "unwrap_failed"
            check(typ == 9 and section == 0 and token in sym, "panic GOT symbol")
        else:
            check(typ == 4 and section != 0, "local PLT32")
            if dep == "reserve":
                check("RawVecInner" in sym and "do_reserve_and_handle" in sym, "reserve")
            else:
                token, n, _ = GRAPH[dep]
                # Before internalization the same compact specializations have
                # normal Rust return conventions. ThinLTO emits internal ones.
                if dep in ("compact", "compact_size"):
                    n = 644 if dep == "compact" else 149
                check(obj.function(token, n)[1] == section, (label, dep, sym))
        out.append(dict(offset=off, width=4, type=typ, addend=add,
                        symbol=sym, role=dep, destination=VA[dep]))
    return out


class Flow:
    """Compare all reachable instructions, allowing only known B-tree scheduling differences."""
    def __init__(self, code, start, label):
        self.ins = {i.address: i for i in MD.disasm(code, start)}
        check(sum(i.size for i in self.ins.values()) == len(code), "partial disassembly")
        self.seen = set()
        self.refs = []
        for i in self.ins.values():
            if i.mnemonic == "nop":
                continue
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                self.refs.append([i.address-start+i.imm_offset, i.operands[0].imm])
            elif any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
                self.refs.append([i.address-start+i.disp_offset, i.address+i.size+i.disp])
        # Only the second xor can move before the copy. Both xors set the
        # same flags. The copy must still precede clearing its source.
        self.setup = {
            "keys": ("mov r13, rax", "xor eax, eax", "xor ebp, ebp"),
            "set_size": ("mov rdi, rcx", "xor ecx, ecx", "xor edx, edx")
        }.get(label, ("mov rbp, rax", "xor eax, eax", "xor ebx, ebx"))

    def skip(self, pc):
        path = set()
        while True:
            check(pc in self.ins and pc not in path, ("bad flow", hex(pc)))
            i = self.ins[pc]
            if i.mnemonic not in ("nop", "jmp"):
                return pc, path
            path.add(pc)
            pc = i.operands[0].imm if i.mnemonic == "jmp" else pc+i.size

    def step(self, pc):
        pc, skip = self.skip(pc)
        self.seen.update(skip)
        self.seen.add(pc)
        i = self.ins[pc]
        after = pc+i.size
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type == X86_OP_IMM, "indirect branch")
            taken = i.operands[0].imm
            if i.mnemonic == "jae":
                return "jb", [after, taken]
            return i.mnemonic, [taken, after]
        if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
            return ("call", i.operands[0].imm), [after]
        if any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            check(i.disp_size == 4 and i.disp_offset+4 == i.size, "RIP operand")
            return (bytes(i.bytes[:-4]), after+i.disp), [after]
        if i.mnemonic in ("xor", "mov"):
            copy, a, b = self.setup
            for pattern in ((copy, a, b), (b, copy, a), (a, b), (b, a)):
                path, seq, pos = set(), [], pc
                for expected in pattern:
                    pos, skip = self.skip(pos)
                    op = self.ins[pos]
                    if op.mnemonic+" "+op.op_str != expected:
                        break
                    path.update(skip | {pos})
                    seq.append(bytes(op.bytes))
                    pos += op.size
                else:
                    if self.ins[self.skip(pos)[0]].mnemonic == "movzx":
                        self.seen.update(path)
                        return tuple(sorted(seq)), [pos]
        return bytes(i.bytes), [] if i.mnemonic in ("ud2", "ret") else [after]


def flow_check(source, target, start, name, sites):
    left, right = (Flow(blob, start, name) for blob in (source, target))
    check(left.refs == [[r["offset"], r["destination"]] for r in sites], "source references")
    check([r[1] for r in left.refs] == [r[1] for r in right.refs], "target references")
    pending, pairs = [(start, start)], set()
    while pending:
        p, q = pending.pop()
        if (p, q) in pairs:
            continue
        pairs.add((p, q))
        a, successors = left.step(p)
        b, expected = right.step(q)
        check(a == b, (name, hex(p-start), hex(q-start), a, b))
        pending.extend(zip(successors, expected, strict=True))
    for graph in (left, right):
        missing = [hex(p-start) for p, i in graph.ins.items()
                   if p not in graph.seen and i.mnemonic != "nop"]
        check(not missing, ("uncompared instructions", missing))
    return dict(source_instructions=len(left.ins), target_instructions=len(right.ins),
                target_references=right.refs, offset_pairs=[[p-start, q-start] for p, q in sorted(pairs)])


def compare_allocation(obj, target):
    """Join the local reserve specialization to the existing jemalloc build."""
    census = HERE.parent / "RE-002-node115-collections-monomorph-census"
    doc = json.loads((census / "census.json").read_bytes())
    bodies = (census / "bodies.bin").read_bytes()
    check(doc["target_sha256"] == SHA and sha(bodies) == doc["bodies_bin_sha256"], "census")
    results = {}
    for start, destinations in [
        (VA["reserve"], [0x64df498, 0x5963650, 0x64df498]),
        (0x5963650, [0x64df580, 0x64df588, 0x64df590, 0x64df480]),
    ]:
        row, = (r for r in doc["windows"] if r["start"] == start)
        pos = row["source_body_offset"]
        code = bodies[pos:pos+row["source_body_len"]]
        original = target.body(start)
        check(sha(code) == row["source_body_sha256"] and sha(original) == row["target_body_sha256"],
              "allocation body")
        sites = [dict(r, destination=dest) for r, dest in zip(row["relocations"], destinations, strict=True)]
        if start == VA["reserve"]:
            _, index = obj.function("do_reserve_and_handle", 142)
            check(obj.body(index) == code, "local reserve specialization")
            for r, (off, typ, add, symbol, _, value) in zip(sites, obj.relocs(index), strict=True):
                check((off, typ, add, value) == (r["offset"], r["type"], r["addend"], 0), "reserve RELA")
                check(("finish_grow" if typ == 4 else "handle_error") in symbol, "reserve callee")
                r["symbol"] = symbol
        check(relocate(code, start, sites) == original, "allocation target bytes")
        results[row["id"]] = dict(source_body_sha256=sha(code), target_body_sha256=sha(original),
                                  prediction_sha256=sha(relocate(code, start, sites)), sites=sites)
    return results


def verify_grow_object(directory, target, allocation):
    """Check the actual external symbols from the retained jemalloc ThinLTO unit."""
    sites = allocation["node115-coll-w12-5963650"]["sites"]
    for file in sorted(directory.glob("hl_w12_coll_bin*hl_w12_coll_lib*.rcgu.o")):
        blob = file.read_bytes()
        if b"finish_grow" not in blob:
            continue
        obj = Object(blob)
        for name, kind, idx, value, n in obj.syms:
            if kind != 2 or "finish_grow" not in name or value or n != 233:
                continue
            code = obj.body(idx)
            if sha(code) != allocation["node115-coll-w12-5963650"]["source_body_sha256"]:
                continue
            symbols = ["_rjem_rallocx", "_rjem_realloc", "_rjem_mallocx", "_rjem_malloc"]
            for site, symbol, rela in zip(sites, symbols, obj.relocs(idx), strict=True):
                check(rela == (site["offset"], 9, -4, symbol, 0, 0), "jemalloc reference")
            check(relocate(code, 0x5963650, sites) == target.body(0x5963650), "finish_grow bytes")
            print(file.name, name, sha(code))
            for site, symbol in zip(sites, symbols):
                slot = site["destination"]
                print(f'+{site["offset"]} {symbol} {slot:#x} -> {target.relative[slot]:#x}')
            return
    raise ValueError("missing complete finish_grow object in collections build")


def verify_code(target, inputs):
    regular, thin = map(Object, inputs)
    data, excerpts, records, others = {}, bytearray(), [], {}
    for name, (token, size, _) in GRAPH.items():
        start = VA[name]
        obj = thin if name.startswith("compact") else regular
        symbol, section = obj.function(token, size)
        source = obj.body(section)
        actual = target.body(start)
        sites = bindings(obj, section, name, target, data)
        relocations = [{k: r[k] for k in ("offset", "width", "type", "addend")} for r in sites]
        linked = relocate(source, start, sites)
        row = dict(name=name, start=start, end=start+len(actual), target_body_sha256=sha(actual),
                   source_symbol=symbol, source_build="thin" if obj is thin else "rlib",
                   source_offset=len(excerpts), source_length=size, source_body_sha256=sha(source),
                   relocations=relocations, sites=sites, prediction_sha256=sha(linked))
        if name in UNEVEN:
            check(len(actual) == size+18, "unexpected extent")
            row["comparison"] = None
            row["flow"] = flow_check(linked, actual, start, name, sites)
            branch = next(i for i in MD.disasm(actual, start) if i.mnemonic == "jb")
            mutated = bytearray(actual)
            mutated[branch.address-start+branch.size-branch.imm_size-1] ^= 1
            try:
                flow_check(linked, bytes(mutated), start, name, sites)
            except ValueError:
                pass
            else:
                raise ValueError("inverted branch accepted")
        else:
            row["comparison"] = compare(source, actual, relocations)
            check(row["comparison"]["relocation_qualified"] and linked == actual, name)
            damaged = bytes([source[0] ^ 1])+source[1:]
            check(not compare(damaged, actual, relocations)["relocation_qualified"], "opcode control")
            for r in sites:
                for key in ("destination", "addend"):
                    altered = [dict(s, **{key: s[key]+int(s is r)}) for s in sites]
                    check(relocate(source, start, altered) != actual, "operand control")
        excerpts.extend(source)
        if name in REGISTER:
            records.append(row)
        else:
            others[name] = row
    check(set(data) == set(LOCATIONS), "data coverage")
    slots = [dict(slot=s, relative=d, end=target.ends[d], body_sha256=sha(target.body(d)))
             for s, d in SLOTS.items()]
    return dict(target_sha256=SHA, builds=[FLAGS+LIB, FLAGS+THIN], records=records,
                related=others, data=data, slots=slots, allocation=compare_allocation(regular, target)), excerpts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--collections-deps", type=Path, help="Retained RE-002 ThinLTO deps directory")
    args = parser.parse_args()
    target = Target()
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
            current = verify_code(target, build(Path(temp)))
        if i == 0:
            first = current
        else:
            check(first == current, "two builds produced different bodies or bindings")
    doc, excerpts = first
    if args.collections_deps:
        verify_grow_object(args.collections_deps, target, doc["allocation"])
    for f, content in [("rebuilt.hex", excerpts.hex()+"\n"), ("records.json", json.dumps(doc, indent=2, sort_keys=True)+"\n")]:
        if args.write:
            (HERE / f).write_text(content)
        check((HERE / f).read_bytes() == content.encode(), f)
    rows = doc["records"]+list(doc["related"].values())
    for r in rows:
        print(f'{r["start"]:#x} {r["name"]} {r["source_length"]}/{r["end"]-r["start"]}',
              f'{len(r["sites"])} sites', "exact at fixed VAs" if r["comparison"] else "flow only")
    for group in (rows, doc["records"]):
        exact = [r for r in group if r["comparison"]]
        print(f'{len(exact)}/{len(group)} equal extents, {sum(r["source_length"] for r in exact)} bytes,',
              f'{sum(len(r["sites"]) for r in exact)} resolved operands in equal extents')
    print("PASS: two builds, target FDEs, operand and branch controls, 3 Locations, 7 slots, 2 allocation helpers")


if __name__ == "__main__":
    main()
