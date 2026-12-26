#!/usr/bin/env python3
"""Byte-identity attempt for the #115 sweep selection callback 0x24e5f90 (negative result, recorded).

Without arguments: checks the target facts this packet cites (FDE, body digest, the instructions that the probe
does not reproduce) from the pinned ELF. With --build: also builds probe/ offline (cargo +1.95.0, target dir under
work/), disassembles the probe's consume_iter instance and compares it instruction by instruction with the target
(addresses and immediates of 4+ hex digits masked). The node is never executed.

  python3 -B research/work-items/RE-001-i3914-l1-shared-rebuild-sweep-selection/verify.py [--build] [--write]
"""
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FN, END = 0x24e5f90, 0x24e61af
GROW_SLOT, GROW = 0x64e4d30, 0x43bc600
DEALLOC_SLOT, SDALLOCX = 0x64df4a0, 0x635de30     # _rjem_sdallocx (RE-002-node115-jemalloc-source-link)


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def norm(insns):
    return [re.sub(r"0x[0-9a-f]{4,}", "ADDR", "%s %s" % (i.mnemonic, i.op_str)).strip() for i in insns]


def target_facts(image):
    require(digest(bytes(image.blob)) == SHA, "wrong target")
    require(image.exact_fde(FN) == (FN, END), "FDE of 0x24e5f90")
    body = bytes(image.blob[image.offset(FN):image.offset(END)])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, FN))
    require(sum(i.size for i in insns) == len(body), "disassembly covers the FDE")
    at = {i.address: (i.mnemonic, i.op_str) for i in insns}
    want = {
        # 20-byte key copied from the row to the stack, once for the five dispatcher calls ...
        0x24e6016: ("mov", "eax, dword ptr [r15 + 0x10]"),
        0x24e601a: ("mov", "dword ptr [rsp + 0x10], eax"),
        0x24e601e: ("movups", "xmm0, xmmword ptr [r15]"),
        0x24e6022: ("movaps", "xmmword ptr [rsp], xmm0"),
        0x24e602b: ("mov", "rdx, rsp"),
        # ... and again for the lookup
        0x24e6097: ("mov", "eax, dword ptr [r15 + 0x10]"),
        0x24e60a3: ("movaps", "xmmword ptr [rsp], xmm0"),
        0x24e60aa: ("mov", "rsi, rsp"),
        # Vec grow through the GOT, sized free through the GOT with flags 0
        0x24e60eb: ("call", "qword ptr [rip + 0x3ffec3f]"),
        0x24e619f: ("xor", "edx, edx"),
        0x24e61a1: ("call", "qword ptr [rip + 0x3ff92f9]"),
        # loop: row base in rbp, key pointer recomputed, end kept on the stack
        0x24e5fd0: ("lea", "r15, [rbp + 0x48]"),
        0x24e611c: ("add", "rbp, 0x60"),
        0x24e6132: ("cmp", "rbp, qword ptr [rsp + 0x48]"),
    }
    for va, ins in want.items():
        require(at.get(va) == ins, "instruction at %#x: %s %s" % (va, ins[0], ins[1]))
    rel = image.relative()
    require(rel.get(GROW_SLOT) == GROW and rel.get(DEALLOC_SLOT) == SDALLOCX, "GOT slots")
    grow = bytes(image.blob[image.offset(GROW):image.offset(GROW) + 0x40])
    g = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(grow, GROW)}
    require(g.get(0x43bc626) == ("mov", "r8d, 1") and g.get(0x43bc62c) == ("mov", "r9d, 0x14"),
            "grow helper passes align 1, element size 20 to finish_grow")
    return dict(fde=[hex(FN), hex(END)], size=len(body), instructions=len(insns), sha256=digest(body),
                grow=dict(slot=hex(GROW_SLOT), target=hex(GROW), element_size=20, align=1),
                dealloc=dict(slot=hex(DEALLOC_SLOT), target=hex(SDALLOCX), flags=0)), insns


def build_probe():
    tgt = ROOT / "work" / "sweep-selection-probe-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=HERE / "probe",
                   env=env, check=True)
    path = tgt / "release" / "sweep_selection_probe"
    with open(path, "rb") as f:
        elf = ELFFile(f)
        syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                if "Folder12consume_iter" in s.name and s["st_size"]]
        require(len(syms) == 1, "one consume_iter instance in the probe (got %d)" % len(syms))
        s = syms[0]
        text = elf.get_section_by_name(".text")
        off = s["st_value"] - text["sh_addr"]
        body = text.data()[off:off + s["st_size"]]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return body, list(md.disasm(body, s["st_value"])), s.name


EXPECTED_VARIANTS_EXACT = {'baseline_equal_instructions': 90, 'best_equal_instructions': 71, 'rows': [{'codegen_units': 'default', 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 'v2'}, {'codegen_units': 2, 'outlined_closures': [279], 'variant': 'v2'}, {'codegen_units': 3, 'outlined_closures': [], 'variant': 'v2'}, {'codegen_units': 6, 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 'v2'}, {'codegen_units': 8, 'outlined_closures': [], 'variant': 'v2'}, {'codegen_units': 12, 'outlined_closures': [], 'variant': 'v2'}, {'codegen_units': 14, 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 'v2'}, {'codegen_units': 24, 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 'v2'}, {'codegen_units': 32, 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 'v2'}, {'codegen_units': 'default', 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [255], 'variant': 'va'}, {'codegen_units': 'default', 'consume_iter_instructions': 87, 'consume_iter_size': 305, 'equal_instructions': 40, 'outlined_closures': [258], 'variant': 'vb'}, {'codegen_units': 'default', 'consume_iter_instructions': 87, 'consume_iter_size': 305, 'equal_instructions': 40, 'outlined_closures': [258], 'variant': 'vc'}, {'codegen_units': 'default', 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [257], 'variant': 've'}, {'codegen_units': 'default', 'consume_iter_instructions': 141, 'consume_iter_size': 517, 'equal_instructions': 71, 'outlined_closures': [], 'variant': 'vf'}, {'codegen_units': 'default', 'consume_iter_instructions': 87, 'consume_iter_size': 305, 'equal_instructions': 40, 'outlined_closures': [253], 'variant': 'vg'}, {'codegen_units': 'default', 'consume_iter_instructions': 86, 'consume_iter_size': 301, 'equal_instructions': 40, 'outlined_closures': [267], 'variant': 'vx2'}, {'codegen_units': 'default', 'outlined_closures': [263], 'variant': 'vxg'}, {'codegen_units': 'default', 'consume_iter_instructions': 141, 'consume_iter_size': 533, 'equal_instructions': 65, 'outlined_closures': [], 'variant': 'vxf'}], 'target_instructions': 144}

def variants_exact_mismatch(value):
    return None if value == EXPECTED_VARIANTS_EXACT else 'variants.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if variants_exact_mismatch(_exact_json.load(open(_exact_dir / 'variants.json'))):
        raise AssertionError('variants.json exact mismatch')
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    fact, tinsns = target_facts(image)
    print("target", SHA)
    print("0x24e5f90..0x24e61af: %d B, %d instructions, sha256 %s" % (fact["size"], fact["instructions"],
                                                                       fact["sha256"]))
    print("target facts: key copies at 0x24e6016 and 0x24e6097, grow via GOT 0x64e4d30 -> 0x43bc600 (20 B, align 1),"
          " sdallocx via GOT 0x64df4a0 with flags 0")
    rec_path = HERE / "records.json"
    if "--build" not in sys.argv:
        rec = json.loads(rec_path.read_text())
        require(rec["target"] == fact, "records.json target facts are current")
        print("OK (target only; --build compares the probe)")
        return
    body, pinsns, name = build_probe()
    a, b = norm(tinsns), norm(pinsns)
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    equal = sum(o[2] - o[1] for o in sm.get_opcodes() if o[0] == "equal")
    hunks = [dict(op=o[0], target=a[o[1]:o[2]], probe=b[o[3]:o[4]]) for o in sm.get_opcodes() if o[0] != "equal"]
    print("probe %s: %d B, %d instructions, sha256 %s" % (name, len(body), len(pinsns), digest(body)))
    print("masked instruction text equal: %d of %d target instructions; %d differing hunks" % (equal, len(a),
                                                                                              len(hunks)))
    for h in hunks:
        print("  %-7s %s  =>  %s" % (h["op"], " ; ".join(h["target"]), " ; ".join(h["probe"])))
    rec = dict(target=fact, probe=dict(size=len(body), instructions=len(pinsns), sha256=digest(body),
                                       equal_instructions=equal, hunks=hunks),
               byte_identical=body == bytes(image.blob[image.offset(FN):image.offset(END)]))
    out = json.dumps(rec, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        rec_path.write_text(out)
        print("records written")
    else:
        require(rec_path.read_text() == out, "records.json matches this build")
        print("records match")
    require(not rec["byte_identical"], "recorded as not identical")
    print("OK")


if __name__ == "__main__":
    main()
