"""RE-009. Bind pre-copy cleanup, sidecar retry and post-open cache selection."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ("RE-009-node115-" + name))
                for name in ("restore-height", "checkpoint-removal-retries", "db-shard-guards")]
import verify_restore
import verify_retry
from verify import Object, SHA256, at, compare, import_name, load_image, require, sha, signed

FMT = 0x37be6f0
DIRECT = {
    0x3915eb4: 0x38b3830, 0x3915ed5: 0x44681e0, 0x3915ee4: 0x38b3ad0,
    0x434bb32: 0x38b3830, 0x434bb4f: 0x44681e0, 0x434bb5e: 0x38b3ad0,
    0x38b3956: 0x1561530, 0x1505ee6: 0x15612a0, 0x15614af: 0x14cbdd0,
    0x38c292d: 0x38c2580,
}
INDIRECT = {
    0x3915ef4: (0x64e9528, 0x38c2690), 0x434bb73: (0x64e9528, 0x38c2690),
    0x38b38bb: (0x64e0928, 0x1500a60), 0x38b392f: (0x64e0928, 0x1500a60),
    0x38b3914: (0x64df6e8, 0x141e3a0), 0x446860a: (0x64e0a58, 0x1505de0),
    0x1505e04: (0x64e0950, 0x1500d20), 0x1505e96: (0x64e0928, 0x1500a60),
    0x1505eb8: (0x64e0940, 0x5c8f4c0), 0x15612e1: (0x64e11f8, 0x5c9bd10),
    0x1561411: (0x64e11f8, 0x5c9bd10), 0x1561385: (0x64e0f70, 0x15ed960),
}
RIP = {
    0x38b38e1: ("lea", FMT), 0x38b38f7: ("mov", 0x64e2078),
    0x38b3903: ("lea", 0x43aa84), 0x38b3943: ("lea", 0x4659e8),
    0x37be6fe: ("jmp", 0x64df720), 0x1505ec3: ("lea", 0x465a30),
    0x1505eca: ("lea", 0x465a18), 0x1561379: ("mov", 0x64e11e8),
    0x38c2718: ("lea", 0x44f3c9), 0x38c25be: ("lea", 0x44f3c9),
}
DATA = {0x4659e8: b"remove_dir", 0x465a30: b"copy_file", 0x43aa84: b"\xc0\x01/\xc0\0",
        0x44f3c9: b"\xc0\x0f/lt_hashes.json\0", 0x465a18: struct.pack("<ddd", 1, 5, 30),
        0x467738: struct.pack("<ddd", .001, .05, 1)}
FACTS = {
    0x3915ea7: "lea rdi, [rsp + 0x98]", 0x3915ebe: "lea rdi, [rsp + 0xc8]",
    0x3915ec6: "lea rsi, [rsp + 0x48]", 0x3915ecb: "lea rdx, [rsp + 0x98]",
    0x3915ed3: "xor ecx, ecx", 0x3915eda: "lea rdi, [rsp + 0xc8]",
    0x3915ee9: "lea rdx, [rsp + 0x48]", 0x3915ef1: "mov rsi, rax",
    0x434bb27: "lea rdi, [rsp + 0xa0]", 0x434bb37: "lea rdi, [rsp + 0xd0]",
    0x434bb3f: "lea rdx, [rsp + 0xa0]", 0x434bb47: "mov rsi, r13",
    0x434bb4a: "mov ecx, 1", 0x434bb54: "lea rdi, [rsp + 0xd0]",
    0x434bb6b: "mov rsi, rax", 0x434bb6e: "mov rdx, r13",
    0x38b38c9: "je 0x38b397d", 0x38b38d7: "mov byte ptr [rsp + 0xe], 2",
    0x38b3937: "je 0x38b3968", 0x38b394f: "mov edx, 0xa", 0x38b3954: "xor ecx, ecx",
    0x38b395b: "test rax, rax", 0x38b395e: "je 0x38b3968", 0x38b3966: "call qword ptr [rcx]",
    0x38b3985: "movups xmm0, xmmword ptr [rbx]", 0x38b3988: "movups xmm1, xmmword ptr [rbx + 0x10]",
    0x38b398c: "movups xmm2, xmmword ptr [rbx + 0x20]", 0x38b3990: "movups xmmword ptr [r14 + 0x20], xmm2",
    0x38b3995: "movups xmmword ptr [r14 + 0x10], xmm1", 0x38b399a: "movups xmmword ptr [r14], xmm0",
    0x4468613: "jne 0x4468950", 0x44687c2: "mov rax, qword ptr [rsp + 0x58]",
    0x44687da: "movups xmmword ptr [rbx + 0x20], xmm2", 0x44687de: "movups xmmword ptr [rbx + 0x10], xmm1",
    0x44687e2: "movups xmmword ptr [rbx], xmm0",
    0x1505e0c: "je 0x1505f1a", 0x1505e9e: "jne 0x1505ec3", 0x1505ec1: "jne 0x1505f02",
    0x1505edb: "mov ecx, 9", 0x1505ee0: "mov r9d, 3", 0x1505ef3: "cmovne rax, rdx",
    0x15612b1: "mov r15, r9", 0x15612b4: "mov r14, r8", 0x15612e7: "test al, 1",
    0x15612e9: "jne 0x15612ff", 0x1561322: "test r14, r14", 0x1561325: "je 0x1561340",
    0x1561334: "je 0x156144a", 0x156133a: "lea rax, [r14 + r15*8]", 0x156133e: "jmp 0x156135c",
    0x1561380: "movsd xmm0, qword ptr [r14]", 0x15613b7: "mov edi, 1",
    0x15613bc: "xor esi, esi", 0x15613c4: "call rbp", 0x15613e0: "cmp eax, 4",
    0x1561417: "cmp rax, 1", 0x156141b: "jne 0x15614c7", 0x1561434: "add r14, 8",
    0x156143f: "cmp r14, qword ptr [rsp + 0x18]", 0x1561444: "jne 0x1561380",
    0x38c26ea: "mov r15, qword ptr [rdx + 8]", 0x38c26ee: "mov r12, qword ptr [rdx + 0x10]",
    0x38c2927: "mov rsi, r15", 0x38c292a: "mov rdx, r12",
}


def trace(im):
    verify_retry.validate(im)
    verify_restore.trace(im)
    slots = im.relative()
    require(slots[0x64e2078] == 0x1696db0 and slots[0x64df720] == 0x167fa70, "formatters")
    require(import_name(im, 0x64e11e8) == "clock_nanosleep", "sleep import")
    for slot, dest in INDIRECT.values():
        require(slots[slot] == dest, f"slot {slot:#x}")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    sites = DIRECT.keys() | INDIRECT.keys() | RIP.keys() | FACTS.keys()
    starts = {im.fde(pc)[0] for pc in sites} | {0x5c9bd10, FMT, 0x1561530, 0x38b3ad0}
    inventory, ins = [], {}
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        body = list(decoder.disasm(raw, start))
        require(sum(i.size for i in body) == end-start, "incomplete body")
        ins.update((i.address, i) for i in body)
        inventory.append(dict(start=start, end=end, instructions=len(body), sha256=sha(raw)))
    require(sites <= ins.keys(), "interior site")

    def valid(pc, raw):
        if pc in DATA:
            return raw == DATA[pc]
        i = next(decoder.disasm(raw, pc), None)
        if not i or i.size != len(raw):
            return False
        if pc in FACTS:
            return i.mnemonic+" "+i.op_str == FACTS[pc]
        if pc in DIRECT:
            return i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm == DIRECT[pc]
        name, dest = ("call", INDIRECT[pc][0]) if pc in INDIRECT else RIP[pc]
        return (i.mnemonic == name and i.operands[-1].type == cs.x86.X86_OP_MEM
                and i.operands[-1].mem.base == cs.x86.X86_REG_RIP and pc+i.size+i.disp == dest)

    controls = 0
    observed = {}
    for pc in sorted(sites | DATA.keys()):
        raw = at(im, pc, len(DATA[pc])) if pc in DATA else bytes(ins[pc].bytes)
        require(valid(pc, raw), f"observation {pc:#x}")
        observed[hex(pc)] = raw.hex()
        for offset in range(len(raw)) if pc in DATA else [-1]:
            mutant = bytearray(raw)
            mutant[offset] ^= 1
            require(not valid(pc, bytes(mutant)), f"accepted mutation {pc:#x}+{offset}")
            controls += 1
    print(len(inventory), "complete FDEs,", controls, "instruction and data changes rejected")
    return inventory, observed


def compare_restore(im, directory):
    inventory, observed = trace(im)
    deps = directory/"release/deps"
    binary = deps.parent/"owned-evm-restore"
    stem, = [p.name for p in deps.glob("owned_evm_restore-*") if p.samefile(binary)]
    live = {s.split()[-1] for s in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if s.split()}
    roots = {}
    for path in sorted(deps.glob(stem+".owned_evm_restore.*.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (name, _, _) in obj.functions.items():
            if name in live and any(s in name for s in (
                "from_checkpoint17", "restore_using17", "copy_sidecar17"
            )):
                require(name not in roots, "ambiguous symbol")
                roots[name] = obj, sec

    def child(pair, needle):
        obj, sec = pair
        record, = [e for e in obj.edges(sec) if needle in e[3][0]]
        _, kind, add, (name, key, pos) = record
        require((add, pos) == (-4, 0), "relocation target")
        if "Display" in needle:
            require(kind == 2 and key in obj.functions, "local display callback")
            return obj, key
        require(kind == 4, "direct call")
        return roots[name]

    # Only the success-capable command handler reaches the file copy.
    candidates = []
    failures = []
    for name, root in roots.items():
        if "from_checkpoint17" not in name:
            continue
        edges = [e[3][0] for e in root[0].edges(root[1])]
        if any("restore_using" in label for label in edges):
            middle = child(root, "restore_using")
            calls = [e[3][0] for e in middle[0].edges(middle[1])]
            for fragment in ("copy_sidecar", "prepare_first_copy_with_mode",
                             "prepare_checkpoint_copy_with_mode"):
                require(sum(fragment in s for s in calls) == 1, fragment)
            candidates.append((root, middle))
        else:
            # The always-failing injected runner stops at the live copy.
            require(sum("prepare_first_copy_with_mode" in s for s in edges) == 1
                    and not any("copy_sidecar" in s or "prepare_checkpoint_copy" in s
                                for s in edges), "failure projection")
            failures.append(root)
    require(len(failures) == 1, "expected one inlined failure path")
    (root, middle), = candidates
    display = child(root, "7Display3fmt")
    record = []
    for start, (obj, sec) in [(0x38b3830, root), (0x44681e0, middle),
                              (0x1505de0, child(middle, "copy_sidecar")), (FMT, display)]:
        _, end = im.exact_fde(start)
        target = at(im, start, end-start)
        name, code, rels = obj.functions[sec]
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = None
        if start == FMT:
            require("6StringNtNt" in name and len(code) == len(target), "String display")
            result = compare(code, target, masks)
            require(result["relocation_qualified"], "formatter bytes")
            edge, = list(obj.edges(sec))
            off, kind, add, (label, _, pos) = edge
            slot = start+off+4+signed(target, off)
            require((off, kind, add, pos) == (16, 9, -4, 0) and "Formatter3pad" in label and
                    slot == 0x64df720 and im.relative()[slot] == 0x167fa70, "padding binding")
            bad = bytes([code[0] ^ 1])+code[1:]
            require(not compare(bad, target, masks)["relocation_qualified"], "changed display")
        else:
            # These Rust functions combine or separate native operations. Keep
            # the raw scope differences visible without assigning byte credit.
            require(len(code) != len(target), "reassess projection")
        print(hex(start), len(target), len(code), result["raw_equal_bytes"] if result else "different scopes")
        record.append(dict(start=start, end=end, target_body_sha256=sha(target),
                           target_hex=target.hex(), symbol=name.split(".llvm.")[0], source_hex=code.hex(),
                           source_body_sha256=sha(code), relocations=masks, comparison=result))
    return dict(target_sha256=SHA256, inventory=inventory, observed=observed, records=record, windows=[])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    payload = json.dumps(compare_restore(load_image(), args.directory), indent=2)+"\n"
    path = HERE/"records.json"
    if args.write:
        path.write_text(payload)
    require(path.read_text() == payload, path.name)
