"""RE-009 #3923. Compare the entire compact Exchange writer without executing #115."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_R15, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items") / HERE.name
SHARD = Path("research/byte-windows/abci-exchange-writer.json")
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import compiler_shard  # noqa: E402
from byte_progress import compare
from fde_extents import parse_cie

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "290b189680a9d08a432c8da1c696f5975e6aa88d33bef5d40eb40248ae43d54d"
START, END = 0x3C13960, 0x3C154C1
MAP, ARRAY, KEY, BEGIN = 0x3D4F6D0, 0x3D50270, 0x41C6110, 0x419A000
ITERATORS = {0x4561FE0: 24, 0x4561C40: 24, 0x4561E80: 96, 0x4561BD0: 16,
             0x4561CB0: 104, 0x4561D20: 48}
HEADERS = {"exchange": 59, "locus": 17, "scl": 14, "meta": 14, "ftr": 10,
           "agent_tracker": 5}
COMPILER = ["rustup", "run", "1.95.0", "rustc"]
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "--edition=2021", "--crate-type=lib",
         "-Copt-level=3", "-Coverflow-checks=true", "-Ccodegen-units=1",
         "--crate-name=writer", "--emit=obj", "writer.rs", "-o", "writer.o"]
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def disassemble(data, at):
    insns = list(CS.disasm(data, at))
    check(insns and insns[-1].address + insns[-1].size == at + len(data),
          f"incomplete disassembly at {at:#x}")
    return insns


def literal_address(i):
    if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP:
        return i.address + i.size + i.operands[1].mem.disp
    return None


def immediate(insns, reg):
    for i in reversed(insns):
        if i.mnemonic == "mov" and i.op_str.startswith(reg + ", ") and i.operands[1].type == X86_OP_IMM:
            return i.operands[1].imm
    raise ValueError(f"no {reg} length at {insns[-1].address:#x}")


def direct(i):
    check(i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM and i.size == 5,
          f"expected direct call at {i.address:#x}")
    return i.operands[0].imm


class Image:
    """Read linked VAs through section bounds and open actual FDEs via the unwind table."""

    def __init__(self, blob):
        check(sha(blob) == DIGEST, "node SHA-256")
        self.blob = blob
        self.elf = ELFFile(io.BytesIO(blob))
        h = self.elf.get_section_by_name(".eh_frame_hdr")
        check(h.data()[:4] == b"\x01\x1b\x03\x3b", "unwind encoding")
        self.base = h["sh_addr"]
        self.index = dict((self.base + a, self.base + b)
                          for a, b in struct.iter_unpack("<ii", h.data()[12:]))
        check(len(self.index) == struct.unpack_from("<I", h.data(), 8)[0], "unwind count")

    def read(self, section, va, size):
        s = self.elf.get_section_by_name(section)
        offset = va - s["sh_addr"]
        check(0 <= offset and 0 < size <= s["sh_size"] - offset, f"outside {section} at {va:#x}")
        pos = s["sh_offset"] + offset
        return self.blob[pos:pos + size]

    def record(self, va):
        n, = struct.unpack("<I", self.read(".eh_frame", va, 4))
        return self.read(".eh_frame", va, n + 4)

    def function(self, va):
        pos = self.index[va]
        fde = self.record(pos)
        delta, start, size = struct.unpack_from("<Iii", fde, 4)
        cie = pos + 4 - delta
        raw = self.record(cie)
        info = parse_cie(raw, 0, 8, len(raw), cie, 0)
        check(info["fde_encoding"] == 0x1B and pos + 8 + start == va, f"bad FDE at {pos:#x}")
        return self.read(".text", va, size)


def build(source=None):
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp)
        (d / "writer.rs").write_bytes((HERE / "writer.rs").read_bytes() if source is None else source)
        subprocess.run(COMPILER + FLAGS, cwd=d, check=True)
        return (d / "writer.o").read_bytes()


class Compiled:
    def __init__(self, obj):
        self.elf = ELFFile(io.BytesIO(obj))
        check(self.elf["e_machine"] == "EM_X86_64" and self.elf["e_type"] == "ET_REL", "object type")
        self.symbols = self.elf.get_section_by_name(".symtab")
        symbol, = [s for s in self.symbols.iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and "11write_state17h" in s.name]
        self.section = self.elf.get_section(symbol["st_shndx"])
        self.data = self.section.data()
        check(symbol["st_value"] == 0 and symbol["st_size"] == len(self.data) == END - START,
              "writer symbol extent")
        self.refs = list(self.relocations(self.section))

    def relocations(self, section):
        table = self.elf.get_section_by_name(".rela" + section.name)
        for r in table.iter_relocations():
            symbol = self.symbols.get_symbol(r["r_info_sym"])
            check(isinstance(symbol["st_shndx"], int), "undefined helper")
            dest = self.elf.get_section(symbol["st_shndx"])
            yield ({"offset": r["r_offset"], "kind": r["r_info_type"], "width": 4,
                    "addend": r["r_addend"], "symbol": symbol.name or dest.name}, dest, symbol)

    @staticmethod
    def literal(dest, symbol):
        check(dest.name.startswith(".rodata"), f"literal section {dest.name}")
        start = symbol["st_value"]
        n = symbol["st_size"] or dest.data_size
        check(0 < n <= dest.data_size - start, "literal size")
        return dest.data()[start:start+n]

    def child_key(self, child):
        """A fixed-key serializer passes a local literal to its first write_str."""
        key = None
        for rel, dest, sym in self.relocations(child):
            if rel["kind"] == 2 and dest.name.startswith(".rodata"):
                key = self.literal(dest, sym)
            if rel["kind"] == 4:
                check("9write_str17h" in dest.name, f"first field call {dest.name}")
                return key
        raise ValueError("missing field key writer")


def unwind(image, built):
    pos = image.index[START]
    linked = image.record(pos)
    origin = pos + 4 - struct.unpack_from("<I", linked, 4)[0]
    check((pos, origin) == (0xE51184, 0xCA6ED8), "frame VAs")
    frame = built.elf.get_section_by_name(".eh_frame")
    rel, = [r for r, dest, _ in built.relocations(frame) if dest.name == built.section.name]
    check((rel["kind"], rel["addend"]) == (2, 0), "FDE initial-location relocation")
    data = frame.data()
    offset = rel["offset"] - 8
    size, displacement = struct.unpack_from("<II", data, offset)
    local = data[offset:offset+size+4]
    cie = offset + 4 - displacement
    n, = struct.unpack_from("<I", data, cie)
    common = data[cie:cie+n+4]
    check(common == image.record(origin) and common[9:12] == b"zR\0", "CIE or LSDA")
    check(len(local) == len(linked) == 80 and local[8:12] == bytes(4)
          and local[:4] == linked[:4] and local[12:] == linked[12:] and local[16] == 0,
          "unwind range, augmentation or CFI")
    return {"cie_va": origin, "fde_va": pos, "cie_hex": common.hex(),
            "object_cie_offset": cie, "object_fde_offset": offset,
            "object_fde_hex": local.hex(), "target_fde_hex": linked.hex(), "lsda": None}


def caller_and_headers(image):
    caller = 0x422ED40
    insns = disassemble(image.function(caller), caller)
    site = next(i for i, x in enumerate(insns) if x.address == 0x422EE82)
    check(direct(insns[site]) == START, "export caller")
    args = [x.mnemonic + " " + x.op_str for x in insns[site-5:site]]
    check(args == ["mov dword ptr [rsp + 0x90], 0x1000400", "mov byte ptr [rsp + 0x94], 0",
                   "lea rdi, [rsp + 0x38]", "lea rdx, [rsp + 0x88]", "mov rsi, r12"],
          "serializer flags or call arguments")
    helper = disassemble(image.function(BEGIN), BEGIN)
    check([direct(i) for i in helper if i.mnemonic == "call"] == [MAP, ARRAY], "nested headers")
    check(helper[8].op_str == "byte ptr [rsi + 0xb], 0", "nested named flag")
    return {"caller": caller, "call": insns[site].address, "setup": args,
            "nested_header": BEGIN, "map": MAP, "array": ARRAY, "key": KEY}


def label(section):
    if "VecDeque" in section and "4iter17h" in section:
        return "iter"
    m = re.fullmatch(r"\.text\._ZN6writer\d+([a-zA-Z0-9_]+)17h[0-9a-f]{16}E", section)
    check(m, f"unknown helper {section}")
    return m[1]


def field_key(image, built, child, va, literal):
    insns = disassemble(image.function(va), va)
    stop = next(i for i, x in enumerate(insns) if x.mnemonic == "call")
    check(direct(insns[stop]) == KEY, f"no write_str at {va:#x}")
    texts = [literal_address(i) for i in insns[:stop] if literal_address(i)]
    if va == 0x3D30460:
        calls = [i for i, x in enumerate(insns) if x.mnemonic == "call"]
        check([direct(insns[i]) for i in calls] == [KEY, ARRAY], "aux calls")
        zero = insns[calls[1]-1]
        roles = [label(section.name) for r, section, _ in built.relocations(child)
                 if r["kind"] == 4]
        check(zero.mnemonic == "xor" and zero.op_str == "edx, edx"
              and roles == ["write_str", "write_array_len"], "aux empty sequence")
    source = built.child_key(child)
    if texts:
        text, = texts
        n = immediate(insns[:stop], "edx")
        expected = image.read(".rodata", text, n)
        check(literal is None and source == expected, f"fixed key at {va:#x}")
        return expected.decode(), text
    check(literal is not None and source is None, f"dynamic key at {va:#x}")
    if va == 0x3D2ED00:
        check(immediate(insns[:stop], "edx") == len(literal) == 22, "fixed key length")
    return literal, None


def inspect(image, built):
    raw = image.function(START)
    check(sha(raw) == BODY, "linked body digest")
    data = built.data
    relocs = [r for r, _, _ in built.refs]
    result = compare(data, raw, relocs)
    check(result["relocation_qualified"], "different instruction outside relocations")
    insns = disassemble(raw, START)
    check(len(insns) == 1466, "instruction count")
    pcs = {i.address for i in insns}
    slots = {}
    branches = 0
    for k, i in enumerate(insns):
        if i.mnemonic.startswith("j"):
            check(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in pcs, "branch boundary")
            branches += 1
        if i.mnemonic == "call":
            slots[i.address - START + i.imm_offset] = (4, k, direct(i))
        elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
            check(literal_address(i) is not None, "unexpected RIP addressing")
            slots[i.address - START + i.disp_offset] = (2, k, literal_address(i))
    check([r["offset"] for r in relocs] == list(slots), "missing, extra or moved relocation")
    check(Counter(r["kind"] for r in relocs) == {2: 72, 4: 161}, "relocation count")

    calls = []
    known = defaultdict(set)
    clones = set()
    literal, text_va, previous = None, None, 0
    for rel, section, symbol in built.refs:
        offset = rel["offset"]
        kind, k, dest = slots[offset]
        check(rel["kind"] == kind and rel["addend"] == -4 and data[offset:offset+4] == bytes(4),
              f"invalid relocation at {offset:#x}")
        if kind == 2:
            check(literal is None, "multiple literals at a single call")
            expected = built.literal(section, symbol)
            check(image.read(".rodata", dest, len(expected)) == expected, f"literal at {dest:#x}")
            literal, text_va = expected.decode(), dest
            continue
        role = label(section.name)
        helper = image.function(dest)
        known[section.name].add(dest)
        block = insns[previous:k]
        previous = k + 1
        count = None
        if literal is not None and dest != 0x3D2ED00:
            check(immediate(block, "edx" if dest == KEY else "ecx") == len(literal),
                  f"literal length at {insns[k].address:#x}")
        if dest in (MAP, ARRAY, KEY, BEGIN):
            check(role == {MAP: "write_map_len", ARRAY: "write_array_len", KEY: "write_str",
                           BEGIN: "start"}[dest], "header or key binding")
            if dest != KEY:
                count = immediate(block, "r8d" if dest == BEGIN else "edx")
        if dest in ITERATORS:
            check(role == "iter" and section.data() == helper,
                  f"deque iterator body at {dest:#x}")
            clones.add(dest)

        path_key, fixed_at = None, None
        if 0x3D2E000 <= dest <= 0x3D38000:
            path_key, fixed_at = field_key(image, built, section, dest, literal)
        offsets = [op.mem.disp for x in block for op in x.operands
                   if op.type == X86_OP_MEM and op.mem.base == X86_REG_R15]
        offsets.extend(x.operands[1].imm for x in block if x.mnemonic == "add"
                       and x.op_str.startswith("r15, ") and x.operands[1].type == X86_OP_IMM)
        calls.append(dict(site=insns[k].address, callee=dest, end=dest+len(helper),
                          role=role, text=text_va, literal=literal, count=count,
                          fixed_at=fixed_at, key=path_key, offsets=offsets))
        literal, text_va = None, None
    check(literal is None and clones == set(ITERATORS), "iterator coverage")
    check(len(known) == 103 and len({c["callee"] for c in calls}) == 104, "call target count")
    check([v for v in known.values() if len(v) != 1] == [{0x4561FE0, 0x4561C40}],
          "unexpected helper alias")
    return result, branches, calls


def fields(calls):
    """Traverse named fields in call order. Nested counts close the enclosing records."""
    stack = []
    pending, iterator, collected = None, None, []
    offsets = []
    for n, c in enumerate(calls):
        dest, text = c["callee"], c["literal"]
        offsets.extend(c["offsets"])
        if dest == ARRAY:
            check(calls[n - 1]["callee"] == MAP and c["count"] == calls[n - 1]["count"],
                  "map/array pair")
            continue
        if dest == MAP and n == 0:
            check(c["count"] == 1, "top-level count")
            stack.append(["", 1])
            offsets = []
            continue
        if dest == KEY:
            check(text and pending is None, "unpaired write_str")
            pending = c
            continue
        if dest in ITERATORS:
            check(pending and iterator is None, "unexpected iterator")
            iterator = c
            continue
        while stack and stack[-1][1] == 0:
            stack.pop()
        check(stack and stack[-1][1] > 0, "field after record end")
        stack[-1][1] -= 1
        if pending:
            name, key_at, origin = pending["literal"], pending["text"], "parent"
            check(c["key"] is None, "two keys for one field")
        else:
            name = c["key"]
            key_at = c["fixed_at"] or c["text"]
            origin = "fixed" if c["fixed_at"] else "dynamic"
        check(name and key_at, f"missing wire key at {c['site']:#x}")
        path = stack[-1][0] + name
        tag = text if pending and text else ""
        stride = None
        if iterator:
            check(c["role"] == "collect", "iterator consumer")
            stride = ITERATORS[iterator["callee"]]
        if c["count"] is not None:
            check(HEADERS.get(name) == c["count"], "nested count")
            stack.append([path + ".", c["count"]])
        elif c["role"] == "ctx":
            offsets.append(0)
        else:
            check(bool(offsets) == (name != "aux"), f"field address for {path}")
        collected.append(dict(path=path, origin=origin, key_va=key_at, call=c["site"], role=c["role"],
                              offset=min(offsets) if offsets else None, count=c["count"],
                              tag=tag, stride=stride))
        pending, iterator, offsets = None, None, []
    check(not any(n for _, n in stack) and not pending and not iterator, "unfinished traversal")
    check(len(collected) == len({r["path"] for r in collected}) == 120, "field count")
    check(Counter(r["origin"] for r in collected) == {"parent": 31, "fixed": 56, "dynamic": 33},
          "key ownership")
    return collected


def table(rows):
    stream = io.StringIO()
    columns = list(rows[0])
    out = csv.DictWriter(stream, columns, delimiter="\t", lineterminator="\n")
    out.writeheader()
    for item in rows:
        def cell(k, value):
            if value in (None, "", []):
                return "-"
            if k in ("site", "callee", "end", "text", "fixed_at", "offset", "key_va", "call"):
                return hex(value)
            if k == "offsets":
                return ",".join(map(hex, sorted(set(value))))
            return value
        out.writerow({k: cell(k, v) for k, v in item.items()})
    return stream.getvalue().encode()


def shard(source_digest):
    evidence = str(PACKET / "records.json")
    return {
        "schema_version": 1,
        "windows": [{
            "id": "node115-abci-exchange-writer-3c13960",
            "target": "node115",
            "component": "abci",
            "label": "Compact ABCI Exchange writer with 59 fields and nested records",
            "source_kind": "rustc 1.95.0 unplaced compiler section",
            "start": START, "end": END,
            "target_body_sha256": BODY,
            "evidence": evidence,
            "boundary_basis": "Complete FDE and Rust function, caller, named fields, direct calls and CFI",
            "source": {"path": str(PACKET / "writer.bin"), "encoding": "binary",
                       "offset": 0, "length": END - START, "body_sha256": source_digest},
            "relocations": {"path": evidence, "pointer": ["records", 0, "relocations"]},
        }],
    }


def encode(obj):
    return (json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n").encode()


def prove(image, built):
    comparison, branches, calls = inspect(image, built)
    traversal = fields(calls)
    call_rows, field_rows = table(calls), table(traversal)
    # Keep the reviewed call-to-role and field bindings independent of refreshes.
    check(sha(call_rows) == "eed4c78df467afc33210d84170332d322fd4840d3a0eb139bf47a7758ca99ea4",
          "call bindings changed")
    check(sha(field_rows) == "5a3c3c3d9d2fcb56aa8535e9a11706952829f733fbe926a97773c2d717fe2594",
          "field bindings changed")
    record = {
        "start": START, "end": END, "target_body_sha256": BODY,
        "source_offset": 0, "source_body_sha256": sha(built.data), "source_section": built.section.name,
        "instructions": 1466, "branches": branches, "calls": len(calls),
        "literal_references": sum(c["text"] is not None for c in calls),
        "call_bindings_sha256": sha(call_rows), "wire_fields_sha256": sha(field_rows),
        "iterator_bodies": [{"address": k, "stride": n, "sha256": sha(image.function(k))}
                            for k, n in ITERATORS.items()],
        "context": caller_and_headers(image), "unwind": unwind(image, built),
        "comparison": comparison, "relocations": [r for r, _, _ in built.refs],
    }
    return record, call_rows, field_rows


def main(emit):
    version = subprocess.check_output(COMPILER + ["-Vv"], text=True)
    check("commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version
          and "LLVM version: 22.1.2" in version, "Rust compiler")
    image = Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    first, second = build(), build()
    check(first == second, "two clean object builds disagree")
    obj = Compiled(first)
    record, calls, order = prove(image, obj)
    records = {"target_sha256": DIGEST, "compiler": COMPILER + FLAGS,
               "source_sha256": sha((HERE / "writer.rs").read_bytes()), "records": [record]}
    outputs = {
        HERE / "writer.bin": obj.data,
        HERE / "records.json": encode(records),
        HERE / "calls.tsv": calls,
        HERE / "fields.tsv": order,
        ROOT / SHARD: encode(shard(sha(obj.data))),
    }
    for path, payload in outputs.items():
        if emit:
            check((ROOT / PACKET).resolve() == HERE and not path.is_symlink(), "output path")
            path.write_bytes(payload)
        elif path == ROOT / SHARD:
            check(compiler_shard(path, HERE.name) == json.loads(payload), f"stale {path.name}")
        else:
            check(path.read_bytes() == payload, f"stale {path.name}")
    m = record["comparison"]
    print(f"node115 {DIGEST} FDE [{START:#x},{END:#x})")
    print(f"rustc 1.95.0, identical builds x2, object SHA-256 {sha(first)}")
    print(f"writer SHA-256 {sha(obj.data)}")
    print(f"raw {m['raw_equal_bytes']}/{m['bytes']}, outside relocations "
          f"{m['equal_non_relocation_bytes']}/{m['non_relocation_bytes']}, "
          f"{m['relocation_bytes']} RELA bytes")
    print(f"{record['instructions']} instructions, {record['branches']} internal jumps, "
          f"{record['calls']} direct calls, {record['literal_references']} literal references")
    print("120 wire fields, 31 parent keys, 56 fixed child keys, 33 dynamic child keys")
    print("6 raw iterator copies, CIE and FDE instructions checked, no LSDA")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true", help="refresh outputs after all checks pass")
    main(parser.parse_args().emit)
