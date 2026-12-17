"""Offline #115 owned lock dispatch comparison. Run from repository root."""
import hashlib
import json
import runpy
import struct
import sys
import subprocess
import types
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i3911-rwlock-maybe-block-in-place"
v = types.SimpleNamespace(**runpy.run_path(str(BASE / "verify.py")))
check = v.require
sha = lambda data: hashlib.sha256(data).hexdigest()
START = 0x4e47900
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
# Actual .eh_frame records, not start-table successor estimates.
FDE = {
    START: 0x1303cc8, 0x5a34440: 0x13a1ea0, 0x4f152a0: 0x130aca4,
    0x5aa3e60: 0x13adbac, 0x4e51960: 0x13055fc, 0x5b0c670: 0x13b3830,
}
ROLES = """site scheduler tls std_location access_error rwlock_location worker
display format site panic_fmt destroy register rwlock_location worker accessor
destroy register scoped reset_message reset_location panic_fmt runtime_message
runtime_location panic_fmt access_location access_error runtime_drop capture
capture worker_drop unwind cleanup cleanup""".split()
CALLS = {"scheduler": 0x5aa3e60, "worker": 0x4f152a0, "capture": 0x4e51960}


def extent(im, start):
    at = FDE[start]
    length, back, pc, size, aug, delta = struct.unpack("<IIiIBi", v.read(im, at, 21))
    cie = at + 4 - back
    header = v.read(im, cie, 25)
    check(header[4:17] == b"\0\0\0\0\x01zPLR\0\x01\x78\x10" and
          header[17:19] == b"\x07\x9b" and header[23:] == b"\x1b\x1b", "CIE")
    check(length >= 17 and aug == 4 and at + 8 + pc == start, "FDE")
    return v.read(im, start, size), at + 17 + delta


def decode(code, start):
    ins = list(MD.disasm(code, start))
    check(sum(i.size for i in ins) == len(code), "incomplete decode")
    return ins


def direct(ins, dest):
    return [i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(dest)]


def extract():
    found = []
    for path in Path(sys.argv[1]).glob("driver.*blocking*.o"):
        obj = v.Object(path)
        for name, sec, offset, size, _ in obj.symbols:
            if not name.startswith("_ZN8blocking20maybe_block_in_place") or size != 927:
                continue
            check(offset == 0 and len(obj.data[sec]) == size, "section")
            with path.open("rb") as f:
                lsda = ELFFile(f).get_section_by_name(".gcc_except_table." + name).data()
            found.append((obj.data[sec], list(obj.rela(sec)), lsda))
    check(len(found) == 1, "expected one owned dispatch")
    return found[0]


def place(im, code, rels):
    # Reuse the disjoint foundation predictions, changing only the Location query.
    resolver = v.resolve_zero_peeking_addresses
    resolver.__globals__["RWLOCK_LOC"] = ("net_utils/src/rw_lock.rs", 130, 37)
    addresses, _ = resolver(im)
    check(addresses["rwlock_location"] == 0x649ee50, "caller data")
    known, roles, masks, symbols = [], [], [], {}
    for (off, kind, add, symbol), role in zip(rels, ROLES, strict=True):
        sym = symbol[0]
        if role in CALLS:
            marker = dict(worker="worker_scope_sret", scheduler="with_scheduler",
                          capture="drop_in_place")[role]
            check(kind == 4 and add == -4 and marker in sym and
                  code[off-1:off+4] == b"\xe8\0\0\0\0", "call slot")
            check(symbols.setdefault(role, sym) == sym, "split callee")
            masks.append((off, role))
        else:
            known.append(dict(offset=off, kind=kind, addend=add, symbol=sym))
            roles.append(role)
    # x86-64 IE to LE relaxation for mov r12, [rip+GOTTPOFF] -> mov r12, imm32.
    v.IE_TO_LE_OPCODES[bytes.fromhex("4c8b25")] = bytes.fromhex("49c7c4")
    placed, _, records = v.place_body(code, known, roles, START, addresses)
    print("predictions", " ".join(f"{x['offset']:x}:{x['role']}={x['predicted']:#x}"
                                  for x in records))
    return placed, masks


def compare(target, placed, masks):
    check(len(target) == len(placed) == 927, "extent")
    masked = set()
    for off, role in masks:
        dest = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        check(dest == CALLS[role], role + " destination")
        masked.update(range(off, off + 4))
    diff = [i for i, (x, y) in enumerate(zip(target, placed, strict=True)) if x != y]
    bad = [hex(i) for i in diff if i not in masked]
    check(not bad, f"unmasked differences {bad[:10]}")
    return len(target) - len(diff), len(target) - len(masked)


def verify():
    im = v.load_image()
    check(sha(im.blob) == v.TARGET_SHA256, "digest")
    print("RE-012 #3911 #115", sha(im.blob), "capstone", cs.__version__,
          "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    code, rels, lsda = extract()
    placed, masks = place(im, code, rels)
    target, table = extent(im, START)
    raw, fixed = compare(target, placed, masks)
    check(len(lsda) == 92 and lsda == v.read(im, table, len(lsda)), "LSDA")
    print(f"start={START:#x} target={sha(target)} unlinked={sha(code)} placed={sha(placed)}")
    print(f"raw={raw}/927 unmasked={fixed}/907 placed=29/34 LSDA={table:#x}+92 exact")
    print("observed only", " ".join(f"+{off:#x}:{r}={CALLS[r]:#x}" for off, r in masks))
    ins = {a: decode(extent(im, a)[0], a) for a in FDE}
    by_pc = {i.address: i for i in ins[START]}
    for i in by_pc.values():
        if i.mnemonic.startswith("j"):
            check(int(i.op_str, 16) in by_pc, "branch boundary")
    for off, role in masks:
        check(START + off - 1 in direct(ins[START], CALLS[role]), "call boundary")
    # CFG
    # Follow normal edges only. Unwind handlers are validated separately by LSDA.
    def reachable(root):
        pending, seen = [root], set()
        while pending:
            pc = pending.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = by_pc[pc]
            if i.mnemonic.startswith("j"):
                pending.append(int(i.op_str, 16))
            if i.mnemonic not in ("ret", "jmp", "ud2"):
                pending.append(pc + i.size)
        return {hex(a) for a in seen if by_pc[a].mnemonic == "call"
                and by_pc[a].op_str in ("0x4f152a0", "0x5aa3e60", "0x4e51960")}

    check(by_pc[START + 0x17].mnemonic == "je", "mode edge")
    zero = reachable(int(by_pc[START + 0x17].op_str, 16))
    other = reachable(START + 0x1d)
    check(zero == {"0x4e47a7c"} and other == zero | {"0x4e47938", "0x4e47b9b"},
          "mode reachability")
    print("selected calls by mode", sorted(zero), sorted(other))
    caller = ins[0x5a34440]
    check(direct(caller, START) == [0x5a34f0d], "consumer")
    args = [(i.mnemonic, i.op_str) for i in caller if 0x5a34efb <= i.address < 0x5a34f0d]
    check(args == [("lea", "rdi, [rsp + 0xc0]"), ("lea", "rsi, [rsp + 0x40]"),
                   ("mov", "edx, 1")], "consumer ABI")
    for a, b in [(0x4f152a0, 0x4fcac10), (0x4f152a0, 0x5b0c670),
                 (0x4e51960, 0x5b0c670)]:
        sites = direct(ins[a], b)
        check(sites, "worker/drop link")
        print(hex(a), "->", hex(b), *map(hex, sites))
    print("caller 0x5a34f0d", args, "instructions", len(by_pc))
    for off, reason in [(0x17, "unmasked differences"), (0x17d, "worker destination"),
                        (0x37c, "capture destination")]:
        damaged = bytearray(target)
        damaged[off] ^= 1
        try:
            compare(damaged, placed, masks)
        except Exception as e:
            if reason not in str(e):
                raise
            print(f"rejected +{off:#x}", reason)
        else:
            raise ValueError("accepted corruption")
    check(placed == (HERE / "placed.bin").read_bytes(), "saved rebuild")


if __name__ == "__main__":
    verify()
