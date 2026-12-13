#!/usr/bin/env python3
"""Rebuild three #115 switch bodies offline and check the table and call bindings."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image
from byte_progress import compare
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SWITCHES = {
    "central": (0x2bda7c0, 0x609f00, 2661),
    "direct": (0x2bdbaa0, 0x60a360, 4293),
    "timed": (0x55f99b0, 0x927b08, 4297),
}
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021"]
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(blob):
    return sha256(blob).hexdigest()


def read_target(blob):
    require(digest(blob) == SHA, "wrong #115 digest")
    return Image(blob)


def compile_roots():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        lib = str(Path(temp) / "libslots.rlib")
        obj = str(Path(temp) / "roots.o")
        subprocess.run(["rustc", "--crate-type=rlib", *FLAGS, HERE.relative_to(ROOT) / "slots.rs",
                        "-o", lib], check=True, cwd=ROOT)
        args = ["rustc", "--extern", "slots=" + lib, *FLAGS, HERE.relative_to(ROOT) / "roots.rs"]
        subprocess.run([*args, "--crate-type=bin", "--emit=obj", "-o", obj], check=True, cwd=ROOT)
        tests = str(Path(temp) / "cases")
        subprocess.run([*args, "--test", "-o", tests], check=True, cwd=ROOT)
        subprocess.run([tests, "--test-threads=1"], check=True, cwd=ROOT)
        return Path(obj).read_bytes()


class Object:
    """ELF64 relocatable object. No copying target bytes into a link or build."""
    def __init__(self, blob):
        require(struct.unpack_from("<HH", blob, 16) == (1, 62), "expected x86-64 ET_REL")
        self.sections = sections(blob)
        self.data = {s["name"]: blob[s["offset"]:s["offset"] + s["size"]] for s in self.sections}
        strings = self.data[".strtab"]
        self.symbols = []
        self.functions = []
        for n, info, _, index, value, size in struct.iter_unpack("<IBBHQQ", self.data[".symtab"]):
            name = strings[n:strings.index(0, n)].decode()
            if info & 15 == 3:
                name = self.sections[index]["name"]
            self.symbols.append((name, index, value, size))
            if info & 15 == 2:
                self.functions.append(self.symbols[-1])

    def relocations(self, section):
        for off, info, addend in struct.iter_unpack("<QQq", self.data[".rela" + section]):
            symbol, _, value, _ = self.symbols[info >> 32]
            require(value == 0, "nonzero symbol offset")
            yield off, info & 0xffffffff, symbol, addend

    def function(self, name):
        prefix = "_ZN5roots8dispatch" + str(len(name)) + name + "17h"
        (symbol, index, value, size), = [s for s in self.functions if s[0].startswith(prefix)]
        text, rodata = ".text." + symbol, ".rodata." + symbol
        body = self.data[text]
        require(value == 0 and size == len(body) and self.sections[index]["name"] == text,
                "function extent differs from text section")
        arms = []
        require(self.data[rodata] == bytes(4 * 92), "unexpected jump table data")
        for off, kind, label, addend in self.relocations(rodata):
            require((off, kind, label) == (4 * len(arms), 2, text), "unexpected table relocation")
            arms.append(addend - off)
        require(len(arms) == 92, "incomplete jump table")
        relocations = []
        for off, kind, label, addend in self.relocations(text):
            require(kind in (2, 4, 9) and addend == -4 and body[off:off+4] == bytes(4),
                    "unexpected text relocation")
            if label == rodata:
                method = "jump_table"
            elif label.startswith(".rodata."):
                require(self.data[label] == struct.pack("<III", 0xf6401a, 0, 0), "wrong literal")
                method = "reassess_data"
            elif label == "_Unwind_Resume" or label.endswith("16panic_in_cleanup"):
                method = label.split("16")[-1]
            else:
                stem = label.removeprefix("_ZN5slots").removeprefix(".text._ZN5roots")
                method = re.search(r"\d+([a-z][a-z_0-9]*)17h[0-9a-f]{16}E$", stem)[1]
            relocations.append(dict(offset=off, kind=kind, width=4, addend=addend,
                                    symbol=label, method=method))
        return symbol, body, arms, relocations


def decode(code, base):
    insns = {i.address: i for i in DECODER.disasm(code, base)}
    require(sum(i.size for i in insns.values()) == len(code), "incomplete disassembly")
    return insns


def dest(ins):
    require(ins.bytes.startswith((b"\xe8", b"\xff\x15")) or
            (ins.mnemonic == "lea" and "rip" in ins.op_str), "unexpected address operand")
    return ins.address + ins.size + struct.unpack_from("<i", ins.bytes, ins.size - 4)[0]


def walk(instructions, entry):
    """First calls on all arm paths, stopping before the optional end clock."""
    pending, seen, calls = [(entry, [])], set(), {}
    skip = []
    no_call = False
    while pending:
        pc, path = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(pc in instructions, f"bad arm edge {pc:#x}")
        ins = instructions[pc]
        if ins.mnemonic == "call":
            calls[pc] = path
            continue
        if ins.mnemonic == "cmp" and ins.op_str == "ebp, 0x3b9aca00":
            skip = path
            no_call = True
            continue
        if ins.mnemonic.startswith("j"):
            pending.append((int(ins.op_str, 0), path + [ins]))
        if ins.mnemonic != "jmp":
            pending.append((pc + ins.size, path + [ins]))
    require(len(calls) <= 1, "ambiguous arm call")
    if not calls:
        return None, no_call, [], skip
    pc, path = next(iter(calls.items()))
    return instructions[pc], no_call, path, skip


def preparation(path, i, source):
    """Compare the instructions on paths to the first call, independently of byte credit."""
    out = []
    for ins in path:
        arg = ins.op_str
        if ins.mnemonic.startswith("j"):
            # Control-flow destinations are followed by walk(), not compared by address.
            arg = ""
        elif "rip" in arg:
            require(i == 64 and ins.mnemonic == "lea" and arg.startswith("rsi,"), "unknown data")
            arg = "rsi, reassess_data"
        elif source:
            # Different stack coloring in the two inner rebuilds. Only rename the
            # 20-byte by-value user copies for these four arms, including the LEA.
            if i in (41, 47, 74):
                arg = arg.replace("[rsp + 0x80]", "[rsp + 0x100]").replace("[rsp + 0x70]", "[rsp + 0xf0]")
            if i == 63:
                arg = arg.replace("[rsp + 0x120]", "[rsp + 0x10]").replace("[rsp + 0x110]", "[rsp]")
                if ins.mnemonic == "lea" and arg == "rcx, [rsp]":
                    out.append(("mov", "rcx, rsp"))
                    continue
        out.append((ins.mnemonic, arg))
    return out


def wrapper_sites(node, start, destination):
    """Direct calls or identical RIP slots inside the corresponding central handler."""
    _, end = node.exact_fde(start)
    code = decode(node.blob[node.offset(start):node.offset(end)], start)
    return [hex(i.address) for i in code.values()
            if i.mnemonic == "call" and i.bytes.startswith((b"\xe8", b"\xff\x15"))
            and dest(i) == destination]


def previous(kind):
    path = HERE.parent / f"action-dispatch-{kind}-115/arms.tsv"
    with path.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require([int(r["index"]) for r in rows] == list(range(92)), "prior arm order")
    return rows


def variants():
    text = (ROOT / "src/action-wire/src/variants.rs").read_text()
    names = re.findall(r'variant_name: "(.*?)"', text)
    require(len(names) == 92, "wire variant count")
    return [re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", n).lower().replace("l1vote", "l1_vote")
            for n in names]


def switch(node, obj, name, source_offset):
    base, table, size = SWITCHES[name]
    _, end = node.exact_fde(base)
    require(end - base == size, "changed FDE extent")
    file_offset = node.offset(base)
    target = node.blob[file_offset:file_offset+size]
    offsets = struct.unpack_from("<92i", node.blob, node.offset(table))
    symbol, body, jumps, relocs = obj.function(name)
    require(len(set(offsets)) == len(set(jumps)) == 92, "shared landing site")
    target_code, rebuilt = decode(target, base), decode(body, 0)
    source_refs = {r["offset"]: r for r in relocs}
    central, timed = previous("router"), previous("timed-router")
    rows = []
    bindings = {"feature": 0x64e1028, "clock": 0x5c842e0, "elapsed": 0x5c84210,
                "jump_table": table, "release": 0x5620aa0 if name == "timed" else 0x2c820a0,
                "_Unwind_Resume": 0x63f0a50, "panic_in_cleanup": 0x64df4c0}
    if name != "central":
        literal = 0x924f14 if name == "timed" else 0x5ff7b8
        bindings["reassess_data"] = literal
        require(struct.unpack_from("<III", node.blob, node.offset(literal)) == (0xf6401a, 0, 0),
                "reassess data differs")
    for i, variant in enumerate(variants()):
        arm = table + offsets[i]
        native, bypass, args, skip = walk(target_code, arm)
        src, src_bypass, src_args, src_skip = walk(rebuilt, jumps[i])
        require(src_bypass == bypass == (name != "central" and i in (0, 61, 63, 64, 75)),
                f"{name} {i} guard paths")
        require((src is None) == (native is None) == (i == 0 and name != "central"),
                f"{name} {i} missing call")
        require(preparation(args, i, False) == preparation(src_args, i, name != "central"),
                f"{name} {i} call preparation")
        if bypass:
            word = {0: 14, 61: 0x154, 63: 0x91, 64: 0x91, 75: 0x92}[i]
            for path in [skip, src_skip]:
                require(any(x.op_str.endswith(f"], {word:#x}") for x in path), f"arm {i} guard word")
                if i == 61:
                    require(any(x.op_str == "qword ptr [rsp + 0x88], rcx" for x in path), "amount")
        slot = result = method = None
        if native is not None:
            result = dest(native)
            if native.bytes[:2] == b"\xff\x15":
                slot = result
                result = node.relative()[slot]
            node.exact_fde(result)
            if name != "central" and i == 52:
                require(result == base and dest(src) == 0, "wrong recursion")
                method = name
            else:
                ref = source_refs[src.address + src.size - 4]
                method = ref["method"]
                expected = variant if name == "central" else {
                    16: "slot16", 28: "spot_user_byte" if name == "direct" else "spot_user",
                    41: "slot41", 63: "slot63", 91: "cdeposit",
                }.get(i, variant)
                require(method == expected and ref["kind"] == (9 if slot else 4),
                        f"{name} {i} expected {expected}, got {method}")
                require(bindings.setdefault(method, slot or result) == (slot or result),
                        f"{name} changed binding for {method}")
        if name == "central":
            require(result == int(central[i]["handler_va"], 0) and arm - base == jumps[i],
                    f"central arm {i} mismatch")
        if name == "timed":
            require(arm == int(timed[i]["arm"], 0) and
                    (hex(slot or result) if result else "-") == timed[i]["handler"],
                    f"timed arm {i} mismatch")
        sites = []
        if name == "direct" and result:
            sites = wrapper_sites(node, int(central[i]["handler_va"], 0), slot or result)
        rows.append([name, i, variant, hex(arm), hex(jumps[i]), int(bypass),
                     hex(native.address) if native else "-", hex(slot) if slot else "-",
                     hex(result) if result else "-", hex(src.address) if src else "-", method or "-",
                     ",".join(sites) or "-"])
    require(len({row[8] for row in rows if row[8] != "-"}) == (92 if name == "central" else 90),
            "unexpected number of distinct callees")
    if name == "direct":
        require(sum(r[-1] != "-" for r in rows) == 57, "direct-to-wrapper cross references")
    for ref in relocs:
        ref["target_va"] = hex(bindings[ref["method"]])
    record = dict(name=name, start=base, end=end, file_offset=file_offset,
                  target_body_sha256=digest(target), table_va=table, source_symbol=symbol,
                  source_body_sha256=digest(body), source_offset=source_offset, source_bytes=len(body),
                  relocations=relocs)
    if name == "central":
        check_central(target, relocs)
        metrics = compare(body, target, relocs)
        require(metrics["relocation_qualified"], "central non-relocation bytes")
        record["comparison"] = metrics
    else:
        # The source recursion is a local call to offset zero, without a relocation.
        # Check the entire multiset as well as each arm. This includes both clocks,
        # the data, and the cleanup tail outside the switch.
        targets = [dest(ins) for ins in target_code.values()
                   if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str)]
        require(sorted(targets) == sorted([base] + [int(r["target_va"], 0) for r in relocs]),
                "inner reference set")
        require(len(body) != size, "review newly aligned candidate")
        record["comparison"] = "extent-mismatch"
    return record, body, rows


def check_central(target, relocs):
    base = SWITCHES["central"][0]
    refs = {i.address + i.size - 4 - base: dest(i) for i in decode(target, base).values()
            if i.mnemonic == "call" or (i.mnemonic == "lea" and "rip" in i.op_str)}
    require(len(refs) == len(relocs) == 100, "central relocation count")
    for r in relocs:
        require(refs[r["offset"]] == int(r["target_va"], 0), "central operand binding")


def run(write):
    node = read_target(NODE.read_bytes())
    obj = Object(compile_roots())
    raw = bytearray()
    records = []
    arms = ["switch\tindex\tvariant\tarm_va\tsource_arm_offset\tcan_skip_call\tcall_va\t"
            "slot_va\tcallee_va\tsource_call_offset\tsource_method\tshared_wrapper_call_va"]
    for name in SWITCHES:
        record, body, rows = switch(node, obj, name, len(raw))
        raw.extend(body)
        records.append(record)
        arms.extend("\t".join(map(str, row)) for row in rows)
        print(name, "target", record["end"] - record["start"], "source", len(body),
              "arms", len(rows), "relocations", len(record["relocations"]))
    packet = dict(target_sha256=SHA, rustc=subprocess.check_output(["rustc", "-Vv"], text=True).splitlines(),
                  flags=FLAGS, capstone=capstone.__version__, records=records)
    for filename, content in {
        "records.json": json.dumps(packet, indent=2) + "\n",
        "arms.tsv": "\n".join(arms) + "\n",
        "rebuilt.hex": "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n",
    }.items():
        if write:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f"{filename} changed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
