"""Rebind raw history dispatch and replay the modern43 checks offline."""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from restore import HERE, PATH, RAW, MODERN as PRIOR_SOURCES, bound, restore
sys.path.insert(0, "tools")
import unwind_compare_115 as unwind

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ITEMS = Path("research/work-items")
MODERN = ITEMS/"RE-009-i3910-modern43"
TABLE = ITEMS/"RE-009-i3910-dicttable44"
ZSTD = ITEMS/"RE-009-i3910-zstd43"


def route():
    z = json.loads(bound(ZSTD/"records.json", "c9e12815f236b70fe25e934e0e1d0995e68c786b3f2681097cb0e52b5cbc4abe"))
    elf = unwind.load_target()
    assert TARGET == unwind.SHA256 == z["target"]
    print("Linux #115", TARGET)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = {}
    for va in (0x628dee0, 0x628cec0, 0x628cc30, 0x62aa6a0):
        row = z["bodies"][hex(va)]
        assert (row["fde"], va+row["size"]) == (elf.fdes[va]["fde"], elf.fdes[va]["end"])
        body = elf.body(va, row["size"])
        assert sha256(body).hexdigest() == row["sha256"]
        print(f'{va:#x} {row["symbol"]} size={len(body)} fde={row["fde"]:#x}')
        for i in md.disasm(body,va):
            decoded[i.address] = i
    expected = {
        0x628dee8: "push 0",
        0x628deea: "push qword ptr [rsp + 0x18]",
        0x628deee: "call 0x628cec0",
        0x628cee0: "mov r14, qword ptr [rsp + 0xe8]",
        0x628cee8: "mov qword ptr [rsp + 0x28], r9",
        0x628ceed: "mov qword ptr [rsp + 0x18], r14",
        0x628cf05: "test r14, r14",
        0x628cf08: "je 0x628cf27",
        0x628cf61: "mov rax, qword ptr [rsp + 0x18]",
        0x628cf66: "test rax, rax",
        0x628cf69: "je 0x628d238",
        0x628d238: "mov rdx, qword ptr [rsp + 0xe0]",
        0x628d240: "mov rsi, qword ptr [rsp + 0x28]",
        0x628d245: "mov rdi, r12",
        0x628d248: "call 0x628cc30",
        0x628cc40: "mov r12, rdx",
        0x628cc44: "mov rbp, rsi",
        0x628cc48: "mov rbx, rdi",
        0x628ccd1: "mov dword ptr [rbx + 0x75f8], 0",
        0x628ccfa: "test rbp, rbp",
        0x628ccfd: "je 0x628cd04",
        0x628ccff: "test r12, r12",
        0x628cd02: "jne 0x628cd10",
        0x628cd10: "cmp r12, 7",
        0x628cd14: "jbe 0x628cd1f",
        0x628cd16: "cmp dword ptr [rbp], 0xec30a437",
        0x628cd1d: "je 0x628cd40",
        0x628cd1f: "add r12, rbp",
        0x628cd22: "mov qword ptr [rbx + 0x74d0], rbp",
        0x628cd29: "mov qword ptr [rbx + 0x74c8], rbp",
        0x628cd30: "mov qword ptr [rbx + 0x74c0], r12",
        0x628cd37: "jmp 0x628cd04",
        0x628cd40: "mov eax, dword ptr [rbp + 4]",
        0x628cd49: "mov dword ptr [rbx + 0x75f8], eax",
        0x628cd4f: "call 0x628c970",
        0x628d250: "cmp rax, -0x78",
        0x628d254: "jbe 0x628cf87",
        0x628cf87: "mov rsi, qword ptr [rsp + 8]",
        0x628cf8c: "mov rdx, r13",
        0x628cf8f: "mov rdi, r12",
        0x628cf92: "call 0x62aa6a0",
        0x62aa6a4: "mov rax, qword ptr [rdi + 0x74c0]",
        0x62aa6ab: "test rdx, rdx",
        0x62aa6ae: "je 0x62aa6ea",
        0x62aa6b0: "cmp rax, rsi",
        0x62aa6b3: "je 0x62aa6ea",
        0x62aa6b5: "mov rdx, rax",
        0x62aa6b8: "movq xmm2, rax",
        0x62aa6bd: "movq xmm0, rsi",
        0x62aa6c2: "mov rcx, rsi",
        0x62aa6c5: "sub rdx, qword ptr [rdi + 0x74c8]",
        0x62aa6cc: "punpcklqdq xmm0, xmm0",
        0x62aa6d0: "sub rcx, rdx",
        0x62aa6d3: "movups xmmword ptr [rdi + 0x74c0], xmm0",
        0x62aa6da: "movq xmm1, rcx",
        0x62aa6df: "punpcklqdq xmm1, xmm2",
        0x62aa6e3: "movups xmmword ptr [rdi + 0x74d0], xmm1",
    }

    def text(i):
        return (i.mnemonic+" "+i.op_str).strip()

    for address, prediction in expected.items():
        insn = decoded[address]
        assert text(insn) == prediction, (hex(address), text(insn))
        print(f"{address:#x} {prediction}")
    # Specific controls alter the threshold, magic, branch target, history
    # pointer fields and the two calls, without writing to the ELF.
    for address, pos in [(0x628cd10,3),(0x628cd16,3),(0x628cd14,1),
                         (0x628cd29,3),(0x62aa6c5,3),(0x628d248,1),(0x628cf92,1)]:
        data = bytearray(decoded[address].bytes)
        data[pos] ^= 1
        altered, = md.disasm(bytes(data),address)
        assert text(altered) != expected[address]
    print(len(expected), "instruction predicates, 7 altered operands rejected")


def packet():
    table = json.loads(bound(TABLE/"records.json",
                      "77fca642e88aa9e612508d99fa3502fa6a8d041d88b047c0f1a63b2766816e73"))
    assert table["target"] == TARGET
    for name in ("fixtures.txt","special.txt","negative.txt","encoded.txt"):
        bound(TABLE/name, table["hashes"][name])
    good = table["tables"]["positive"]
    assert good["5-7-128"]["blocks"]["dict"] == [80,128]
    seen = set()
    for row in (TABLE/"fixtures.txt").read_text(encoding="utf-8").splitlines():
        _, v, tag, start, n, raw, plain, d = row.split()
        if tag in ("7","64"):
            key = (int(v), int(tag), 0 if d=="-" else len(bytes.fromhex(d)))
            blocks = good["-".join(map(str,key))]["blocks"]
            assert blocks["data"] == [int(start),int(n)]
            if d != "-":
                pos, length = blocks["dict"]
                assert bytes.fromhex(raw)[pos:pos+length] == bytes.fromhex(d)
            seen.add(key)
    assert seen == {(v,tag,n) for v in range(6) for tag in (7,64) for n in (0,128)}
    build = (HERE/"build.log").read_text(encoding="utf-8")
    for digest in RAW.values():
        assert digest in build
    for f in ("harness.rs", "reference.cc"):
        assert sha256((HERE/f).read_bytes()).hexdigest() in build
    assert "8 passed; 0 failed" in build
    assert sha256((MODERN/"tables.tsv").read_bytes()).hexdigest() in build
    initial = (HERE/"initial.log").read_text(encoding="utf-8")
    assert "('frame-reset', (1, 131072), 'native disagreement')" in initial
    log = bound(HERE/"dictionary.log", "1d438f5356a879cb7add8dff9ac6bcc76d889c8dc4cf408668f14d032dbfa877").decode()
    replay = (HERE/"replay.log").read_text(encoding="utf-8")
    roundtrip = (HERE/"roundtrip.log").read_text(encoding="utf-8")
    for file in (HERE/"raw.patch",HERE/"dictionary.log",HERE/"replay.log",
                 MODERN/"tables.tsv",MODERN/"gaps.tsv"):
        assert sha256(file.read_bytes()).hexdigest() in roundtrip
    for name,digest in PRIOR_SOURCES.items():
        assert f"{digest}  restored/{PATH}/{name}" in roundtrip
        assert f"{RAW[name]}  roundtrip/{PATH}/{name}" in roundtrip
    for name in ("post","fast-initial","scalar-initial"):
        line, = (line for line in (MODERN/(name+".log")).read_text(encoding="utf-8").splitlines()
                 if line.startswith("count "))
        assert line in replay
    assert sha256((MODERN/"gaps.tsv").read_bytes()).hexdigest() in replay
    print("24 independent tag 7/64 handles covering every v0..5 with and without history")
    for text in log.splitlines():
        if text.startswith(("dictionary required","encoded history","count ")):
            assert text in replay
            print(text)
    assert "count 2704 differences 0 " in log and "version-split 1" in log
    assert "wrong history rejected 112 wrong result accepted 114" in log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proposal", type=Path, default=Path("."))
    ap.add_argument("--unchanged", type=Path, default=Path("."))
    args = ap.parse_args()
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        restore(args.proposal, root/"prior", unchanged=args.unchanged)
        restore(root/"prior", root/"roundtrip", forward=True)
        for path, digest in RAW.items():
            bound(root/"roundtrip"/PATH/path, digest)
        run = subprocess.check_output([sys.executable, "-B", str(MODERN/"verify.py"),
                                       "--proposal", str(root/"prior")])
        assert run == (MODERN/"offline.log").read_bytes()
    print("rawdict44 -> modern43 -> rawdict44 exact, modern43 verifier reproduced")
    route()
    packet()


if __name__ == "__main__":
    main()
