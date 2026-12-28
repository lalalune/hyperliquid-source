#!/usr/bin/env python3
"""RE-011 #3922: re-derive the eth_getLogs reply JSON facts from the pinned node #115 bytes.

Static checks (FDE extents, call edges from the eth_getLogs request poll and from the receipt
writer to the Vec<Log> writer, the Log writer's key strings, lengths and field offsets), then the
interpreted vectors with their mutation controls (logjson.py --check), and the share of each
writer's instructions the vectors execute. Nothing is executed.

    python3 -B research/work-items/RE-011-i3922-log-json/verify.py
"""

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115 as x  # noqa: E402

FDES = {  # .eh_frame FDE start -> end
    0x25BD2A0: 0x25BD375,  # Vec<Log> sequence writer
    0x299E070: 0x299E249,  # Log map writer
    0x22F2F70: 0x22F30C8,  # bounded reply buffer write_all
    0x260BD60: 0x260BF57,  # reply writer that calls 0x25bd2a0 (eth_getLogs path)
    0x262D5C0: 0x262D688,  # "logs" map-entry writer (receipt path)
    0x298A370: 0x298A48E,  # inner receipt writer
}
CALLS = {  # call or tail-jump site -> direct target
    0x2D07A3F: 0x22D34A0,  # eth_getLogs request poll 0x2d06f90 -> reply builder
    0x22D362E: 0x260BD60,
    0x260BF16: 0x25BD2A0,
    0x25BD2D9: 0x299E070,  # first element
    0x25BD320: 0x299E070,  # later elements, after ','
    0x299DCF7: 0x298A370,  # receipt writer 0x299db20 -> inner receipt
    0x298A45D: 0x262D5C0,  # key "logs"
    0x262D653: 0x25BD2A0,  # tail jump: receipt logs use the same Vec<Log> writer
}
# Log writer 0x299e070: (lea site of the key, key, key length immediate site, field offset or
# None when the field pointer is the Log itself, writer called).
FIELDS = [
    (0x299E0AA, b"address", 0x299E0B6, 0x78, 0x25A84B0),
    (0x299E0D1, b"topics", 0x299E0DD, 0x40, 0x25AC080),
    (0x299E0F0, b"data", 0x299E0FC, 0x58, 0x25A2FC0),
    (0x299E112, b"blockHash", 0x299E11E, 0x90, 0x2594AB0),
    (0x299E131, b"blockNumber", 0x299E140, 0x00, 0x258FF40),
    (0x299E162, b"blockTimestamp", 0x299E171, 0x10, 0x258FF40),
    (0x299E18B, b"transactionHash", 0x299E197, 0xB1, 0x2594AB0),
    (0x299E1B2, b"transactionIndex", 0x299E1C1, 0x20, 0x258FF40),
    (0x299E1DC, b"logIndex", 0x299E1EB, 0x30, 0x258FF40),
    (0x299E205, b"removed", 0x299E211, 0xD2, 0x25B8B70),
]
BYTES = {
    0x299E07D: "48 8d 35 86 36 c6 fd",  # leaq '{' (0x60170a)
    0x299E153: "48 83 7b 10 00",        # cmpq $0, 0x10(%rbx): blockTimestamp None -> no key
    0x299E22C: "e8 7f be 07 00",        # call 0x2a1a0b0 (map end '}')
    0x25BD2E3: "4d 69 e7 d8 00 00 00",  # imulq $0xd8 (element size)
    0x22F2F99: "49 39 46 18",           # cmpq %rax, 0x18(%r14): len + n against max_len
}
STRINGS = {0x5F1452: b"[", 0x5F1454: b",", 0x5F1456: b"]", 0x60170A: b"{", 0x459E60: b"logs",
           0x6447EC: b"Memory capacity exceeded"}


def rip_target(image, va):
    row = x.decode(lambda a, n: image.blob[image.offset(a):image.offset(a) + n], va)
    return va + row.size, row


def main():
    image = x.load_image()
    blob = image.blob
    checks = 0

    def at(va, n):
        return bytes(blob[image.offset(va):image.offset(va) + n])

    for start, end in FDES.items():
        assert image.exact_fde(start) == (start, end), (hex(start), image.fde(start))
        checks += 1
    for site, target in CALLS.items():
        op = at(site, 1)[0]
        assert op in (0xE8, 0xE9), hex(site)
        rel = int.from_bytes(at(site + 1, 4), "little", signed=True)
        assert site + 5 + rel == target, (hex(site), hex(site + 5 + rel))
        checks += 1
    for lea, key, len_site, offset, writer in FIELDS:
        raw = at(lea, 7)
        assert raw[:2] in (b"\x48\x8d", b"\x4c\x8d") and raw[2] & 0xC7 == 0x05, hex(lea)
        key_va = lea + 7 + int.from_bytes(raw[3:7], "little", signed=True)
        assert at(key_va, len(key)) == key, (hex(lea), at(key_va, len(key)))
        assert at(len_site, 1) == b"\xba" and int.from_bytes(at(len_site + 1, 4), "little") == len(key), hex(len_site)
        # the next call after the length immediate is the field writer
        call = len_site + 5
        while at(call, 1) != b"\xe8":
            call += 1
        assert call - len_site < 16
        assert call + 5 + int.from_bytes(at(call + 1, 4), "little", signed=True) == writer, hex(call)
        checks += 3
    # field offsets: the pointer handed to each field writer (rcx), read from the instruction stream
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=0x299e070",
                           "--stop-address=0x299e249", str(x.BINARY)], capture_output=True, text=True, check=True).stdout
    for needle in ("leaq\t0x78(%rbx), %rcx", "leaq\t0x40(%rbx), %rcx", "leaq\t0x58(%rbx), %rcx",
                   "leaq\t0x90(%rbx), %rcx", "movq\t%rbx, (%rsp)", "leaq\t0x10(%rbx), %rax",
                   "leaq\t0xb1(%rbx), %rcx", "leaq\t0x20(%rbx), %rax", "leaq\t0x30(%rbx), %rax",
                   "addq\t$0xd2, %rbx"):
        assert needle in text, needle
        checks += 1
    for va, hexbytes in BYTES.items():
        assert at(va, len(bytes.fromhex(hexbytes))) == bytes.fromhex(hexbytes), hex(va)
        checks += 1
    for va, s in STRINGS.items():
        assert at(va, len(s)) == s, hex(va)
        checks += 1
    print("static checks: %d passed" % checks, flush=True)

    rc = subprocess.run([sys.executable, "-B", str(HERE / "logjson.py"), "--check"]).returncode
    if rc:
        return rc

    import logjson
    seen = set()
    for case in logjson.vectors():
        w = logjson.Writer(image)
        w.run(case)
        seen |= w.m.seen
    for start, end in ((0x25BD2A0, 0x25BD375), (0x299E070, 0x299E249)):
        insns, va = [], start
        while va < end:
            _, row = rip_target(image, va)
            if row.op != "int3":
                insns.append(va)
            va += row.size
        hit = sum(v in seen for v in insns)
        print("coverage %#x: %d of %d instructions executed" % (start, hit, len(insns)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
