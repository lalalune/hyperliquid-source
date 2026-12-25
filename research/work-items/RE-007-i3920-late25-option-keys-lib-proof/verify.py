# SPDX-License-Identifier: MIT
"""Offline RE-007 #3920 selector 6 proof. Run from the repository root."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = Path("research/byte-windows/dex-registry-l1map-option-keys.json")
ROOT = Path(__file__).resolve().parents[3]
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def collectors(read):
    for w in json.loads(SHARD.read_text())["windows"]:
        start = w["start"]
        s = w["source"]
        body = Path(s["path"]).read_bytes()[s["offset"]:s["offset"] + s["length"]]
        target = read(start, w["end"] - start)
        require(len(body) == len(target) == 789, "extent")
        require(sha(body) == s["body_sha256"], "source body")
        require(sha(target) == w["target_body_sha256"], "target body")
        fields = (96, 234, 251, 484, 630, 747, 777, 785)
        mask = {i + j for i in fields for j in range(4)}
        diff = {i for i, (a, b) in enumerate(zip(body, target)) if a != b}
        require(diff <= mask, "non-relocation delta")
        ins = list(MD.disasm(target, start))
        require([i.address + i.size - start - 4 for i in ins if i.mnemonic == "call"]
                == list(fields), "call fields")
        stores = [i for i in ins if i.mnemonic == "mov" and
                  i.op_str in ("qword ptr [rax], 1", "qword ptr [r13 + rbx - 8], 1")]
        require(len(stores) == 2, "first/rest tag")
        print(f"{start:#x} source={sha(body)} target={sha(target)}")
        print("diff", sorted(diff), "outside=0 tags", *(i.bytes.hex() for i in stores))


def caller(read, base, end, table, site, collector, out, loop4, helper3, helper4):
    code = read(base, end - base)
    ins = list(MD.disasm(code, base))
    index = {i.address: n for n, i in enumerate(ins)}
    ops = [f"{i.mnemonic} {i.op_str}" for i in ins]

    def seq(pc, *expected):
        n = index[pc]
        require(ops[n:n + len(expected)] == list(expected), (hex(pc), ops[n:n + len(expected)]))
        return ins[n + len(expected)].address

    def branch(pc, name, limit=10):
        n = index[pc]
        for i in ins[n:n + limit]:
            if i.mnemonic.startswith("j") or i.mnemonic == "call":
                require(i.mnemonic == name, (hex(i.address), i.mnemonic, name))
                return int(i.op_str, 16), i.address + i.size
        raise ValueError(hex(pc))

    lea = next(i for i in ins[:22] if i.op_str.startswith("rax, [rip"))
    require(lea.address + lea.size + lea.disp == table, "table")
    seq(lea.address + lea.size, "movsxd rcx, dword ptr [rax + rcx*4]",
        "add rcx, rax", "movzx r12d, bpl")
    require("mov r13, rcx" in ops[:14] and "mov ebp, edx" in ops[:14]
            and "jmp rcx" in ops[:22], "selector/mode")
    entry = table + struct.unpack("<i", read(table + 24, 4))[0]
    reg = "rdi" if base == 0x2c37ee0 else "r14"
    pc = seq(entry, f"mov rax, qword ptr [{reg} + 0x6c8]", "mov rcx, rax", "neg rcx")
    ring, tree = branch(pc, "jno")
    require(branch(tree, "je")[0] < ring, "tree root")
    join, _ = branch(ins[index[ring] - 1].address, "jmp")
    empty, head = branch(seq(ring, f"mov rdx, qword ptr [{reg} + 0x6e0]",
                             "test rdx, rdx"), "je")
    split, contiguous = branch(seq(head, f"mov rcx, qword ptr [{reg} + 0x6d8]",
                                  "xor esi, esi", "cmp rcx, rax", "cmovae rsi, rax",
                                  "sub rcx, rsi", "mov rdi, rax", "sub rdi, rcx",
                                  "mov rsi, rdx", "sub rsi, rdi"), "ja")
    seq(contiguous, "add rdx, rcx", "xor esi, esi", "mov rax, rdx", f"jmp {split:#x}")
    require(seq(empty, "xor ecx, ecx", "xor eax, eax", "xor esi, esi") == split, "empty ring")
    data = "rdx" if reg == "rdi" else reg
    if reg == "rdi":
        split = seq(split, "mov rdx, qword ptr [rsp + 0x28]")
    stop = seq(split, f"mov rdx, qword ptr [{data} + 0x6d0]",
               "imul rdi, rcx, 0xb8", "add rdi, rdx", "imul rax, rax, 0xb8",
               "add rax, rdx", "imul rcx, rsi, 0xb8", "add rcx, rdx", "mov r8d, 2")
    require(stop == join, "ring discriminator")
    require(ops[index[join]] == f"mov qword ptr [rsp + {out+40:#x}], r8", "iterator")
    pc = seq(site - 10, f"lea rdi, [rsp + {out:#x}]", f"lea rsi, [rsp + {out+40:#x}]",
             f"call {collector:#x}", "cmp bpl, 2")
    gate, low = branch(pc, "jae")
    drop, _ = branch(low, "jmp")
    seq(drop, f"mov rsi, qword ptr [rsp + {out:#x}]", "test rsi, rsi")
    other, active = branch(seq(gate, "add r12d, -3", "cmp r12d, 2"), "jae")
    cleanup, nonempty = branch(active, "je")
    seq(nonempty, "shl rbx, 4")
    mode3, mode4 = branch(nonempty, "jne")
    require(loop4 in index and mode4 <= loop4 < mode4 + 24, "mode 4 entry")
    require(ops[index[mode4]-2] == "cmp bpl, 4", "mode split")
    require(branch(other, "je")[0] == cleanup, "empty")
    reject, fall = branch(branch(other, "je")[1], "jne")
    require(ops[index[fall]-2] == "cmp r13, 4", "selector 6 != 4")
    check, _ = branch(reject, "jmp")
    skip, _ = branch(seq(check, "cmp byte ptr [rbx], 0"), "jne")
    seq(skip, "add rbx, 0x10", "cmp rbx, r12", f"je {cleanup:#x}")
    print(f"{base:#x} table={table:#x}[6]->{entry:#x} tree/ring={tree:#x}/{ring:#x}"
          f" join={join:#x} call={site:#x}:{read(site,5).hex()}->{collector:#x}")
    print(f"  slices={split:#x} stride=184 empty={empty:#x} contiguous={contiguous:#x}")
    print(f"  <2 drop={drop:#x} gate={gate:#x} other={other:#x}"
          f" tag-skip={check:#x}:{read(check,5).hex()}->{skip:#x} end={cleanup:#x}")
    loop3, _ = branch(mode3, "jmp")
    for mode, loop, ptr, arg, flag, last, helper in (
        (3, loop3, "r13", "rcx", "r8", "r9", helper3),
        (4, loop4, "r14" if base == 0x2c37ee0 else "rbp", "rdx", "rcx", "r8", helper4),
    ):
        pc = seq(loop, f"mov r15, qword ptr [{ptr}]", f"mov r12, qword ptr [{ptr} + 8]",
                 f"mov {arg}, r12", "test r15, r15")
        direct, _ = branch(pc, "jne")
        seq(direct, "xor r15, 1")
        dest, after = branch(direct, "call", 18)
        setup = ops[index[direct]:index[after]]
        require(dest == helper and f"mov {flag}, r15" in setup
                and f"mov {last}, r12" in setup, "helper arguments")
        if mode == 3:
            step, _ = branch(after, "je")
            seq(step, "add r13, 0x10", "cmp r13, rbx", f"je {cleanup:#x}")
            require(step + 13 == loop, "mode 3 loop")
        else:
            seq(after, f"add {ptr}, 0x10", f"cmp {ptr}, rbx")
            require(branch(after, "jne")[0] == loop, "mode 4 loop")
        print(f"  mode={mode} loop={loop:#x} direct={direct:#x} xor={read(direct,4).hex()}"
              f" call={after-5:#x}:{read(after-5,5).hex()}->{dest:#x} {arg}/{flag}/{last}=key/0/key")
    return check + 3


def main():
    print("RE-007 #3920 node #115", DIGEST)
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(sha(f.read()) == DIGEST, "ELF digest")
        elf = ELFFile(f)
        require(elf["e_machine"] == "EM_X86_64", "architecture")

        def read(addr, size):
            f.seek(next(elf.address_offsets(addr, size)))
            return f.read(size)

        collectors(read)
        for args in (
            (0x2c37ee0, 0x2c38bbe, 0x60a78c, 0x2c38992, 0x22b2750, 56, 0x2c38220, 0x2a83ef0, 0x2a88380),
            (0x5589950, 0x558a5fb, 0x926bd0, 0x558a3c7, 0x5acab10, 56, 0x5589c90, 0x55806e0, 0x55883a0),
            (0x558a600, 0x558b2d3, 0x926bec, 0x558b0a0, 0x5acab10, 72, 0x558a940, 0x5580d10, 0x5588670),
        ):
            bad = caller(read, *args)
            require(read(bad, 1) == b"\x75", "short jne")
            def corrupt(addr, size):
                raw = bytearray(read(addr, size))
                if addr <= bad < addr + size:
                    raw[bad - addr] ^= 1
                return bytes(raw)
            try:
                caller(corrupt, *args)
            except ValueError as error:
                require(error.args[0] == (hex(bad), "je", "jne"), "unexpected rejection")
                print(f"  control {bad:#x} jne->je rejected")
            else:
                raise ValueError("inverted filter accepted")

    work = ROOT / "work"
    manifest = "src/node115-dex-registry-l1map-option-keys/l/Cargo.toml"
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j1", "--manifest-path", manifest]
    run = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                         env=dict(os.environ, TMPDIR=str(work), CARGO_TARGET_DIR=str(work / "target")))
    if run.returncode:
        raise SystemExit(run.stderr + run.stdout)
    for name in ("wrapped_ring_keeps_zero_and_duplicates_across_the_split",
                 "tree_snapshot_survives_map_drop_and_preserves_unsigned_order"):
        require(f"test keys::tests::{name} ... ok" in run.stdout, name)
    print(*cmd)
    print("PASS wrapped ring all 256 mode bytes, ordered tree snapshot, both empty forms")


if __name__ == "__main__":
    MD.detail = True
    main()
