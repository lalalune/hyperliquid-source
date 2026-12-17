#!/usr/bin/env python3
"""Static node #115 approval guards, fresh Rust projections and upper closure ledger."""
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-007-node115-dex-registry-vote-event"))
from rebuild import BINARY_PATH, EXPECTED_BINARY_SHA256, load_fde_map
import byte_progress

START, END = 0x4527670, 0x4527821
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(body):
    ins = {i.address - START: i for i in MD.disasm(body, START)}
    require(sum(i.size for i in ins.values()) == END - START, "partial decode")
    for off, mnemonic, target in [
        (0x1A, "jae", 0x168), (0x4C, "jo", 0x6B), (0x69, "jne", 0x8D),
        (0x97, "jne", 0xE0), (0xA8, "je", 0x74), (0xC8, "je", 0x74),
        (0xDE, "jmp", 0x133), (0xF4, "jne", 0x74), (0x101, "jae", 0x74),
        (0x13D, "je", 0x74), (0x148, "jne", 0x157), (0x151, "jne", 0x74),
        (0x163, "jmp", 0x6F),
    ]:
        require(ins[off].mnemonic == mnemonic and ins[off].operands[0].imm == START + target
                and target in ins, f"edge {off:#x}")
    for off, expected in {
        0x16: "cmp rdx, qword ptr [rcx + 0x10]", 0x2A: "imul r14, rdx, 0x510",
        0x3D: "call 0x44e0810", 0x42: "xor eax, eax",
        0x44: "cmp rax, qword ptr [r13 + r14 + 0x378]",
        0x4E: "movabs rax, 0x8000000000000000", 0x5B: "mov rbp, qword ptr [r13 + 0x408]",
        0x62: "lea r12, [rax + 1]", 0x66: "cmp rbp, r12", 0x6B: "mov byte ptr [rbx + 2], 1",
        0x74: "mov word ptr [rbx], r14w", 0x94: "cmp rbp, rax", 0xBE: "call 0x35bea90",
        0xC3: "cmp dword ptr [rsp + 0x10], 1", 0xD4: "lea rax, [rax + rcx*2]",
        0xD8: "add rax, 0xe8", 0xE8: "call 0x455ada0", 0xF2: "test al, 1",
        0xFA: "cmp rdx, qword ptr [r13 + 0x420]", 0x107: "add rdx, qword ptr [r13 + 0x418]",
        0x113: "cmovae rax, rbp", 0x117: "sub rdx, rax", 0x121: "lea rcx, [rdx + rdx*4]",
        0x125: "lea rcx, [rdx + rcx*4]", 0x129: "add rcx, rdx", 0x12F: "add rax, 0x14",
        0x133: "movzx eax, byte ptr [rax]", 0x143: "cmp byte ptr [rsp + 4], 0",
        0x15C: "cmp qword ptr [rax], r12", 0x15F: "sete byte ptr [rbx + 2]",
        0x168: "mov word ptr [rsp + 0x10], 0x156",
    }.items():
        require(ins[off].mnemonic + " " + ins[off].op_str == expected, hex(off))
    require(ins[0x17D].address + ins[0x17D].size + ins[0x17D].disp == 0x648B990, "Location")
    for off in (0x6F, 0xA0, 0xED, 0x136, 0x14A):
        require(ins[off].mnemonic == "mov" and ins[off].op_str.startswith("r14w, "), "tag register")
    tags = [ins[i].operands[1].imm for i in (0x6F, 0xA0, 0xED, 0x136, 0x14A, 0x13B, 0x14F)]
    require(tags == [0x1A2, 0x19D, 0x19D, 0x19D, 0x120, 2, 1], "tags or predicates")
    return tags


def expected(tags):
    ok, tree_miss, ring_miss, absent, rejected, missing, bit = tags
    for index in range(6):
        for key in range(27):
            for reducing in (0, 1):
                if index < 2:
                    yield index, key, reducing, ok, 1
                    continue
                tag = ok
                if index >= 4 or key in (0, 26):
                    tag = tree_miss if index in (3, 4) else ring_miss
                else:
                    value = (2, 0, 1)[key % 3]
                    if value == missing:
                        tag = absent
                    elif not reducing and value & bit:
                        tag = rejected
                yield index, key, reducing, tag, 0 if tag == ok else 2


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = "cargo +1.95.0 rustc --release --offline --locked --quiet -- -Csave-temps"
        print(cmd)
        subprocess.run(cmd.split(), cwd=HERE, check=True, env=dict(os.environ, CARGO_TARGET_DIR=tmp))
        release = Path(tmp) / "release"
        bodies = []
        for obj in (release / "deps").glob("dex_class-*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if "dex_class5check17h" in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                    section = elf.get_section(sym["st_shndx"])
                    require(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "STT_FUNC")
                    bodies.append(section.data())
        body, = bodies
        rows = subprocess.check_output([release / "dex_class"], text=True).splitlines()
        return body, [tuple(map(int, row.split())) for row in rows]


def excerpt(source, length):
    offset = source["offset"]
    data = (ROOT / source["path"]).read_bytes()[offset:offset+length]
    require(sha(data) == source["body_sha256"], "source digest")
    return data


def audit(text, fdes):
    closure = json.loads((HERE.parent / "RE-007-node115-dex-registry-closure/records.json").read_bytes())
    rows = sorted((int(r["start"], 16), int(r["end"], 16), r["size"])
                  for key in ("dex_registry_location_fdes", "dex_registry_business_fdes")
                  for r in closure[key] if int(r["start"], 16) >= 0x3800000)
    require(len(rows) == 245 and sum(r[2] for r in rows) == 778952, "closure")
    require(all(a[1] <= b[0] for a, b in zip(rows, rows[1:])), "closure overlap")
    windows = sorted((w for w in byte_progress.load_registry(ROOT)["windows"]
                      if w["target"] == "node115"), key=lambda w: w["start"])
    placements = 0
    index = 0
    count, size = Counter(), Counter()
    for start, end, length in rows:
        require(fdes[start] == end and end - start == length, "FDE")
        while index < len(windows) and windows[index]["end"] <= start:
            index += 1
        label = "no window"
        if index < len(windows) and windows[index]["start"] < end:
            w = windows[index]
            require((w["start"], w["end"]) == (start, end) and
                    (index+1 == len(windows) or windows[index+1]["start"] >= end), "overlap")
            target = text(start, end)
            require(sha(target) == w["target_body_sha256"], "window digest")
            label = w["component"]
            if label == "dex-registry" and w["source"]["path"].endswith("/placed.bin"):
                label = "DEX placed"
                old = w["prior_candidate"]
                before, after = excerpt(old["source"], length), excerpt(w["source"], length)
                ref = old["relocations"]
                relocs = json.loads((ROOT / ref["path"]).read_bytes())
                for key in ref["pointer"]:
                    relocs = relocs[key]
                restored = bytearray(after)
                fields = []
                for r in relocs:
                    off = r["offset"]
                    require(r["width"] == 4 and before[off:off+4] == bytes(4), "prior field")
                    if after[off:off+4] != bytes(4):
                        require(after[off:off+4] == target[off:off+4], "placed value")
                        restored[off:off+4] = bytes(4)
                        fields.append(hex(off))
                require(fields and restored == before, "placement reversal")
                placements += len(fields)
                print(hex(start), "excluded placed fields", *fields)
        count[label] += 1
        size[label] += length
    print("placed DEX fields", placements)
    for label in sorted(count):
        print(label, count[label], size[label])


def main():
    data = BINARY_PATH.read_bytes()
    require(sha(data) == EXPECTED_BINARY_SHA256, "target")
    print(HERE.name, sha(data), capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    node = ELFFile(io.BytesIO(data))
    section = node.get_section_by_name(".text")
    delta = section["sh_addr"] - section["sh_offset"]

    def text(a, b):
        return data[a-delta:b-delta]

    fdes = load_fde_map()
    require(fdes[START] == END, "approval extent")
    for address in (0x44E0810, 0x35BEA90, 0x455ADA0):
        require(address in fdes, "helper start")
    slot = 0x64E7A90
    require([r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] == slot and r["r_info_type"] == 8] == [START], "GOT")
    for caller in (0x5551540, 0x5551920):
        require(fdes[caller] == caller + 980, "caller")
        instructions = {i.address:i for i in MD.disasm(text(caller, fdes[caller]), caller)}
        for site in (caller + 0x1A3, caller + 0x1E7):
            call = instructions[site]
            require(call.bytes[:2] == b"\xff\x15" and site + 6 + call.disp == slot, "caller slot")
            print(hex(site), "->", hex(slot), "->", hex(START))
        require(instructions[caller+0x1F8].op_str == "eax, 0x1a2", "return tag")
    body = text(START, END)
    tags = decode(body)
    for off in (0x1B, 0x4D, 0x6A, 0x98, 0xBF, 0xE9, 0x130, 0x13C, 0x149, 0x14C, 0x14D, 0x152, 0x180):
        bad = bytearray(body)
        bad[off] ^= 1
        try:
            decode(bad)
        except ValueError:
            continue
        raise ValueError(f"mutation accepted {off:#x}")
    print("13 corruptions rejected")
    (ROOT / "work").mkdir(exist_ok=True)
    obj, rows = build()
    require((obj, rows) == build(), "fresh builds differ")
    require(rows == list(expected(tags)), "approval matrix")
    print(len(rows), "fixture results agree", Counter(r[3:] for r in rows))
    print("UNMATCHED unlinked", len(obj), sha(obj), "target", len(body), sha(body))
    audit(text, fdes)


if __name__ == "__main__":
    main()
