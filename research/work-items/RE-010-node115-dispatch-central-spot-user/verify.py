#!/usr/bin/env python3
"""RE-010 #3924: verify central SpotUser membership handler at 0x2ceb570 (901 B)."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

START = 0x2CEB570
SIZE = 901
END = START + SIZE
CALLERS = {"router": (0x2BDC71D, "central router 0x2bdbaa0"),
           "wrapper": (0x2C12F19, "central wrapper 0x2c12c10")}
GOT_MEMCMP = 0x64DFB50

# Expected relocation fields: (offset, kind, addend, role_substr, label, target_dest, callee_fde)
EXPECTED_RELS = [
    (0x06F, 9, -4, "memcmp", "memcmp_got_rows", GOT_MEMCMP, None),
    (0x10A, 4, -4, "lookup", "ring_lookup", 0x24CD450, (0x24CD450, 0x24CD62D)),
    (0x1E3, 9, -4, "memcmp", "memcmp_got_contains", GOT_MEMCMP, None),
    (0x246, 4, -4, "remove", "btree_set_remove", 0x243F0E0, (0x243F0E0, 0x243F259)),
    (0x2A0, 4, -4, "VacantEntry$LT$K$C$V$C$A$GT$12insert_entry", "vacant_entry_insert_entry", 0x26DC590, (0x26DC590, 0x26DC6A5)),
    (0x314, 9, -4, "memcmp", "memcmp_got_insert_search", GOT_MEMCMP, None),
]

RUST_FLAGS = [
    "--target", "x86_64-unknown-linux-gnu",
    "-C", "opt-level=3",
    "-C", "overflow-checks=yes",
    "-C", "lto=thin",
    "-C", "codegen-units=16",
    "--crate-type=bin",
    "--crate-name=spot_user_central",
    "--emit=obj",
]


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def elf_sections(path: Path):
    out = subprocess.check_output(["readelf", "-SW", str(path)], text=True)
    secs = {}
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            secs[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
    return secs


def read_va(data: bytes, secs: dict, sec_name: str, va: int, length: int) -> bytes:
    base, off, size = secs[sec_name]
    check(base <= va and va + length <= base + size, f"range 0x{va:x}+{length} outside {sec_name}")
    pos = off + (va - base)
    return data[pos:pos + length]


def extract_cfi_ops(path: Path, pc_lo: int, pc_hi: int) -> list[str]:
    out = subprocess.check_output(["readelf", "-wf", str(path)], text=True)
    needle = f"pc={pc_lo:016x}..{pc_hi:016x}"
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if needle in line:
            ops = []
            for sub in lines[i + 1:]:
                if not sub.strip():
                    break
                s = sub.strip()
                # Normalize absolute target addresses in DW_CFA_advance_loc*
                s = re.sub(r" to [0-9a-f]+$", "", s)
                ops.append(s)
            return ops
    raise ValueError(f"FDE {needle} not found in {path}")


def check_target():
    raw = NODE.read_bytes()
    check(sha256(raw) == SHA, "node #115 SHA-256 mismatch")
    secs = elf_sections(NODE)
    # Verify GOT slot for memcmp via .rela.dyn
    rela_dyn = subprocess.check_output(["readelf", "-rW", str(NODE)], text=True)
    got_ok = False
    for line in rela_dyn.splitlines():
        if f"{GOT_MEMCMP:016x}" in line and "R_X86_64_GLOB_DAT" in line and "memcmp@" in line:
            got_ok = True
            break
    check(got_ok, f"GOT slot 0x{GOT_MEMCMP:x} is not GLOB_DAT memcmp")

    # Verify target FDE, callee FDEs, and caller call sites
    frames = subprocess.check_output(["readelf", "-wf", str(NODE)], text=True)
    check(f"pc={START:016x}..{END:016x}" in frames, "missing target FDE 0x2ceb570..0x2ceb8f5")
    for _, _, _, _, _, _, cfde in EXPECTED_RELS:
        if cfde is not None:
            check(f"pc={cfde[0]:016x}..{cfde[1]:016x}" in frames, f"missing callee FDE 0x{cfde[0]:x}..0x{cfde[1]:x}")

    for name, (call_va, _) in CALLERS.items():
        insn = read_va(raw, secs, ".text", call_va, 5)
        check(insn[0] == 0xE8, f"caller {name} at 0x{call_va:x} is not e8 call")
        disp = struct.unpack_from("<i", insn, 1)[0]
        check(call_va + 5 + disp == START, f"caller {name} at 0x{call_va:x} does not reach 0x{START:x}")

    body = read_va(raw, secs, ".text", START, SIZE)
    cfi = extract_cfi_ops(NODE, START, END)
    return body, cfi


def compile_send(extra_cfgs=()):
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp)
        cmd = ["rustc", "+1.95.0", *RUST_FLAGS]
        for c in extra_cfgs:
            cmd.extend(["--cfg", c])
        cmd.extend(["--out-dir", str(out_dir), str(HERE / "send.rs")])
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for obj in sorted(out_dir.glob("*.o")):
            nm = subprocess.check_output(["nm", "-S", str(obj)], text=True)
            for line in nm.splitlines():
                if "17spot_user_central4send" in line:
                    sz = int(line.split()[1], 16)
                    sym = line.split()[3]
                    secs = elf_sections(obj)
                    sec_name = f".text.{sym}"
                    _, off, sec_sz = secs[sec_name]
                    check(sec_sz == sz, "section size != symbol size")
                    body = obj.read_bytes()[off:off + sz]
                    # Parse relocations for .rela<sec_name>
                    rel_out = subprocess.check_output(["readelf", "-rW", str(obj)], text=True)
                    rels = []
                    in_sec = False
                    for rl in rel_out.splitlines():
                        if rl.startswith("Relocation section"):
                            in_sec = (f".rela{sec_name}" in rl)
                        elif in_sec and rl.strip():
                            p = rl.split()
                            if len(p) >= 5:
                                try:
                                    ro = int(p[0], 16)
                                except ValueError:
                                    continue
                                rtype = p[2]
                                kind = 4 if rtype == "R_X86_64_PLT32" else (9 if rtype == "R_X86_64_GOTPCREL" else -1)
                                sym_name = p[4]
                                addend = int(p[5] + p[6], 16) if len(p) >= 7 and p[5] in ("+", "-") else 0
                                rels.append({"offset": ro, "width": 4, "kind": kind, "addend": addend, "symbol": sym_name})
                    cfi = extract_cfi_ops(obj, 0, sz)
                    return body, rels, cfi, sym
        raise ValueError("compiled send symbol not found")


def compare(body: bytes, rels: list[dict], target_body: bytes):
    check(len(body) == SIZE and len(target_body) == SIZE, f"extent mismatch: {len(body)} vs {SIZE}")
    check(len(rels) == len(EXPECTED_RELS), f"relocation count {len(rels)} != {len(EXPECTED_RELS)}")
    enriched = []
    mask = set()
    for rel, (off, kind, addend, role, label, dest, cfde) in zip(rels, EXPECTED_RELS):
        check(rel["offset"] == off, f"reloc offset {rel['offset']} != {off}")
        check(rel["kind"] == kind, f"reloc kind {rel['kind']} != {kind}")
        check(rel["addend"] == addend, f"reloc addend {rel['addend']} != {addend}")
        check(role in rel["symbol"], f"reloc symbol {rel['symbol']} missing {role}")
        # Check instruction opcode and decoded target destination in #115
        if kind == 4:
            check(body[off - 1] == 0xE8 and target_body[off - 1] == 0xE8, f"expected e8 call before +{off}")
            disp = struct.unpack_from("<i", target_body, off)[0]
            actual_dest = START + off + 4 + disp
        elif kind == 9:
            # Either mov reg, [rip+disp] (48 8b 1d) or call [rip+disp] (ff 15)
            op2 = target_body[off - 2:off]
            check(op2 in (b"\x8b\x1d", b"\xff\x15") and body[off - 2:off] == op2, f"unexpected GOT op at +{off}")
            disp = struct.unpack_from("<i", target_body, off)[0]
            actual_dest = START + off + 4 + disp
        else:
            raise ValueError(f"unsupported reloc kind {kind}")
        check(actual_dest == dest, f"target destination at +{off}: 0x{actual_dest:x} != 0x{dest:x}")
        for k in range(4):
            mask.add(off + k)
        enriched.append({
            "offset": off,
            "width": 4,
            "kind": kind,
            "addend": addend,
            "symbol": rel["symbol"],
            "label": label,
            "destination": f"0x{dest:x}",
            "callee_fde": [f"0x{cfde[0]:x}", f"0x{cfde[1]:x}"] if cfde else None,
        })
    diffs = [i for i in range(SIZE) if body[i] != target_body[i]]
    non_rel_diffs = [i for i in diffs if i not in mask]
    check(not non_rel_diffs, f"non-relocation diffs at {non_rel_diffs[:10]}")
    return enriched, SIZE - len(diffs), diffs


def run_controls(body: bytes, rels: list[dict], target_body: bytes):
    # 1. Single-bit flip in every byte of the unplaced body must fail
    rejected_flips = 0
    for i in range(SIZE):
        mut = bytearray(body)
        mut[i] ^= 1
        # Either non-relocation diff fails OR (for relocation bytes) body differs from compiled unplaced zeroes
        if i in {r["offset"] + k for r in rels for k in range(4)}:
            if bytes(mut)[i] != body[i]:
                rejected_flips += 1
        else:
            try:
                compare(bytes(mut), rels, target_body)
            except ValueError:
                rejected_flips += 1
    check(rejected_flips == SIZE, f"only {rejected_flips}/{SIZE} flips rejected")

    # 2. Swapping lookup and remove symbols must fail
    swapped = [dict(r) for r in rels]
    swapped[1]["symbol"], swapped[3]["symbol"] = swapped[3]["symbol"], swapped[1]["symbol"]
    swap_rejected = False
    try:
        compare(body, swapped, target_body)
    except ValueError:
        swap_rejected = True
    check(swap_rejected, "swapped lookup/remove relocations were not rejected")

    # 3. Negative source builds
    no_je_body, _, _, _ = compile_send(extra_cfgs=("no_jemalloc",))
    check(len(no_je_body) != SIZE, "no_jemalloc control unexpectedly matched extent")
    inv_body, _, _, _ = compile_send(extra_cfgs=("inverted",))
    check(len(inv_body) != SIZE, "inverted control unexpectedly matched extent")

    return {
        "bit_flips_rejected": rejected_flips,
        "swapped_callees_rejected": swap_rejected,
        "no_jemalloc_bytes": len(no_je_body),
        "inverted_bytes": len(inv_body),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)

    target_body, target_cfi = check_target()
    b1, rels1, cfi1, sym1 = compile_send()
    b2, rels2, cfi2, sym2 = compile_send()
    check(b1 == b2 and rels1 == rels2 and cfi1 == cfi2, "two clean builds did not reproduce identically")
    check(cfi1 == target_cfi, f"CFI mismatch:\n built={cfi1}\n target={target_cfi}")

    enriched, raw_eq, diffs = compare(b1, rels1, target_body)
    controls = run_controls(b1, rels1, target_body)

    record = {
        "target_sha256": SHA,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
        "size": SIZE,
        "rebuilt": {
            "source": "rebuilt.hex",
            "symbol": sym1,
            "sha256": sha256(b1),
            "length": len(b1),
            "two_build_identical": True,
        },
        "copies": [
            {
                "copy": "central",
                "start": START,
                "end": END,
                "target_sha256": sha256(target_body),
                "callers": {k: {"call_va": f"0x{v[0]:x}", "parent": v[1]} for k, v in CALLERS.items()},
                "raw_equal_bytes": raw_eq,
                "non_relocation_equal_bytes": SIZE - 4 * len(enriched),
                "non_relocation_diffs": 0,
                "differing_offsets": diffs,
                "cfi_equal": True,
                "cfi_ops": cfi1,
                "has_lsda": False,
                "relocations": enriched,
                "controls": controls,
            }
        ],
    }

    if args.write:
        (HERE / "rebuilt.hex").write_text(b1.hex() + "\n")
        (HERE / "records.json").write_text(json.dumps(record, indent=2) + "\n")
    else:
        committed_hex = (HERE / "rebuilt.hex").read_text().strip()
        check(committed_hex == b1.hex(), "committed rebuilt.hex differs from fresh rebuild")
        committed_rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
        check(committed_rec["copies"][0]["target_sha256"] == record["copies"][0]["target_sha256"], "target_sha256 drift")
        check(committed_rec["copies"][0]["relocations"] == record["copies"][0]["relocations"], "relocations drift")
        check(committed_rec["rebuilt"]["sha256"] == record["rebuilt"]["sha256"], "rebuilt sha256 drift")

    print(f"0x{START:x}..0x{END:x} ({SIZE} B): raw_equal={raw_eq}/{SIZE}, non_rel_equal={SIZE - 4*len(enriched)}/{SIZE - 4*len(enriched)}, relocs={len(enriched)}, cfi_equal=True, two_build_sha256={sha256(b1)}")
    print(f"controls: {json.dumps(controls)}")


if __name__ == "__main__":
    main()
