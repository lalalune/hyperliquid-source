#!/usr/bin/env python3
"""Compare probe3 functions with #115 0x239afd0 and 0x1570f30 (MIT)."""
import difflib, hashlib, re, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

NODE = Path(__file__).resolve().parents[4] / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = Cs(CS_ARCH_X86, CS_MODE_64)


def read(path, va, n):
    data = Path(path).read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    for i in range(struct.unpack_from("<H", data, 56)[0]):
        t, _, off, v, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
        if t == 1 and v <= va < v + fs:
            return data[off + va - v: off + va - v + n]
    raise SystemExit(f"{va:x} not mapped in {path}")


def norm(code, base):
    out = []
    for i in md.disasm(code, base):
        s = f"{i.mnemonic} {i.op_str}"
        if i.mnemonic.startswith("j") or i.mnemonic == "call":
            s = i.mnemonic + (" REL" if i.op_str.startswith("0x") or "rip" in i.op_str else " " + i.op_str)
        elif "rip" in i.op_str:
            s = i.mnemonic + " RIP"
        out.append(s)
    return out


def summary(probe, target):
    diff = [d for d in difflib.unified_diff(probe, target, lineterm="", n=0) if d[:1] in "+-" and d[:2] not in ("++", "--")]
    rip = sum(1 for x in probe if x == "lea RIP")
    return f"insn={len(probe)}/{len(target)} diff_lines={len(diff)} rip_leas={rip}"


def main():
    assert hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, "wrong target"
    tgt = {va: norm(read(NODE, va, n), va) for va, n in ((0x239AFD0, 843), (0x1570F30, 286))}
    print(f"target 0x239afd0 size=843 insn={len(tgt[0x239AFD0])} rip_leas={sum(1 for x in tgt[0x239AFD0] if x == 'lea RIP')}")
    for so, pattern, va in ((sys.argv[1], r"\d(s_[a-z_]+?)(?:s_0|0E)", 0x239AFD0), (sys.argv[2], r"^(w_deadline)$", 0x1570F30)):
        rows = []
        for line in subprocess.run(["nm", "-S", so], capture_output=True, text=True, check=True).stdout.splitlines():
            p = line.split()
            if len(p) != 4:
                continue
            m = re.search(pattern, p[3])
            if not m or (va == 0x239AFD0 and ("9ExtractIf" not in p[3] or "4next" not in p[3] or "remove_kv" in p[3] or "from_iter" in p[3])):
                continue
            a, n = int(p[0], 16), int(p[1], 16)
            rows.append(f"{m.group(1)} vs {va:#x}: size={n}/{843 if va == 0x239AFD0 else 286} " + summary(norm(read(so, a, n), a), tgt[va]))
        print("\n".join(sorted(rows)))


if __name__ == "__main__":
    main()
