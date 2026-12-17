"""RE-009: #115 mode-one restore admission, after 0x44681e0 returns at 0x434bb4f.

Static only: checks the SHA-256, reads the ELF and never runs it. Reuses the ELF
reader of RE-009-node115-restore-publication-staging. A plain run must reproduce
records.json byte for byte; --write regenerates it.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-restore-publication-staging"))
import verify as base  # noqa: E402

require, TEXT = base.require, base.TEXT

# Exact FDE extents.
FUNCTIONS = {
    "compose": (0x434B9F0, 0x434BD95),
    "into_hub": (0x38B3AD0, 0x38B3F8C),
    "evm_fold": (0x37BEFD0, 0x37BF11F),
    "load": (0x38C2690, 0x38C2A3E),
    "save": (0x38C2580, 0x38C268F),
    "read_sidecar": (0x422E730, 0x422EAB5),
}

FACTS = {
    # Composer: restore with mode 1, hub from its output, load with the row.
    0x434BB47: (TEXT, "mov rsi, r13"),
    0x434BB4A: (TEXT, "mov ecx, 1"),
    0x434BB4F: (TEXT, "call 0x44681e0"),
    0x434BB54: (TEXT, "lea rdi, [rsp + 0xd0]"),
    0x434BB5C: (TEXT, "xor esi, esi"),
    0x434BB5E: (TEXT, "call 0x38b3ad0"),
    0x434BB6B: (TEXT, "mov rsi, rax"),
    0x434BB6E: (TEXT, "mov rdx, r13"),
    0x434BB71: (TEXT, "xor ecx, ecx"),
    0x434BB73: ("slot", 0x64E9528, 0x38C2690),
    # Hub: shard kind byte 2 (EvmState), then the EVM open in the fold.
    0x38B3B94: (TEXT, "mov byte ptr [rsp + 0x88], 2"),
    0x37BF00C: (TEXT, "call 0x4524660"),
    # Load: the row's path, {}/lt_hashes.json, read, result tag, drop, save.
    0x38C26EA: (TEXT, "mov r15, qword ptr [rdx + 8]"),
    0x38C26EE: (TEXT, "mov r12, qword ptr [rdx + 0x10]"),
    0x38C2718: ("lea", "rsi", 0x44F3C9),
    0x38C272A: ("slot", 0x64DF6E8, 0x141E3A0),
    0x38C273A: ("lea", "rcx", 0x646E818),
    0x38C2749: (TEXT, "call 0x422e730"),
    0x38C274E: (TEXT, "cmp dword ptr [rsp + 0x930], 1"),
    0x38C2756: (TEXT, "jne 0x38c27af"),
    0x38C2760: (TEXT, "mov qword ptr [rsp + 0x2450], 0"),
    0x38C276C: (TEXT, "lea rdi, [rsp + 0x3570]"),
    0x38C2783: (TEXT, "mov edx, 0x818"),
    0x38C278E: (TEXT, "lea rdi, [rsp + 0x3d88]"),
    0x38C27A8: (TEXT, "call qword ptr [rax]"),
    0x38C27AA: (TEXT, "jmp 0x38c2836"),
    0x38C27AF: (TEXT, "mov eax, dword ptr [rip + 0x2c2da23]"),
    0x38C27B7: (TEXT, "jne 0x38c2978"),
    0x38C284A: (TEXT, "call 0x3d4cbe0"),
    0x38C2867: (TEXT, "call 0x3c27f30"),
    0x38C287C: (TEXT, "call 0x3d4c7c0"),
    0x38C2899: (TEXT, "call 0x3c284f0"),
    0x38C28AE: (TEXT, "call 0x3d4d000"),
    0x38C28C8: (TEXT, "call 0x3c28210"),
    0x38C292D: (TEXT, "call 0x38c2580"),
    0x38C29B3: ("slot", 0x64DF9F0, 0x5C87D50),
    # Sidecar reader: a non-regular path becomes "missing file: {}" with tag 1.
    0x422E74D: (TEXT, "mov rbx, rdi"),
    0x422E76E: ("slot", 0x64E0950, 0x1500D20),
    0x422E776: (TEXT, "je 0x422e786"),
    0x422E797: ("lea", "rax", 0x446B15),
    0x422E7DD: ("slot", 0x64DF6E8, 0x141E3A0),
    0x422E7E8: (TEXT, "call 0x43030c0"),
    0x422E7ED: (TEXT, "jmp 0x422e915"),
    0x422E915: (TEXT, "mov qword ptr [rbx + 8], rax"),
    0x422E919: (TEXT, "mov qword ptr [rbx], 1"),
}
MISSING = 0x446B15

GATE = 0x64F01D8
TEMPLATE = 0x44F3C9
LOCATION = 0x646E818
# References that would test a marker or a path shape: is_file 0x1500d20
# (slot 0x64e0950), is_dir 0x1500a60 (slot 0x64e0928), the marker writer
# 0x1505a50 (slot 0x64e09e0) and the typed-marker join 0x1696b90.
MARKER_TARGETS = {0x1500D20, 0x1500A60, 0x1505A50, 0x1696B90}
MARKER_SLOTS = {0x64E0950, 0x64E0928, 0x64E09E0}


def check_facts(img):
    owners = {pc: next(n for n, (s, e) in FUNCTIONS.items() if s <= pc < e) for pc in FACTS}
    controls, equivalent, observed = 0, 0, {}
    for pc, fact in sorted(FACTS.items()):
        ins = {i.address: i for i in img.sweep(FUNCTIONS[owners[pc]][0])}
        require(pc in ins, f"instruction boundary {pc:#x}")
        raw = bytes(ins[pc].bytes)
        require(img.valid(pc, raw, fact), f"fact {pc:#x} {fact}")
        for offset in range(len(raw)):
            mutant = bytearray(raw)
            mutant[offset] ^= 1
            if img.valid(pc, bytes(mutant), fact):
                require(offset == 0 and raw[0] & 0xF0 == 0x40 and base.rip(ins[pc]) is not None,
                        f"accepted mutation {pc:#x}+{offset}")
                equivalent += 1
            else:
                controls += 1
        observed[hex(pc)] = [owners[pc], raw.hex(), f"{ins[pc].mnemonic} {ins[pc].op_str}"]
    return controls, equivalent, observed


def inventory(img, name, extent=None):
    """Direct branch targets leaving the body and RIP-relative references."""
    start, end = extent or FUNCTIONS[name]
    direct, refs = {}, {}
    for ins in img.sweep(start):
        if ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
            op = ins.op_str
            if op.startswith("0x"):
                target = int(op, 16)
                if not start <= target < end:
                    direct.setdefault(hex(target), []).append(hex(ins.address))
        addr = base.rip(ins)
        if addr is not None:
            slot = img.relative.get(addr)
            key = hex(addr)
            refs.setdefault(key, {"sites": [], "relocated": hex(slot) if slot else None})
            refs[key]["sites"].append(hex(ins.address))
    return direct, refs


def marker_hits(direct, refs):
    return sorted({t for t in direct if int(t, 16) in MARKER_TARGETS} |
                  {a for a, r in refs.items() if int(a, 16) in MARKER_SLOTS or
                   (r["relocated"] and int(r["relocated"], 16) in MARKER_TARGETS)})


def location(img):
    raw = img.read(LOCATION, 24)
    pointer = img.relative.get(LOCATION)
    length, line, column = struct.unpack_from("<QII", raw, 8)
    require(pointer is not None and 0 < length < 256, "location layout")
    return dict(file=img.read(pointer, length).decode(), line=line, column=column)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=base.ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = base.Image(args.target)
    extents = {}
    for name, (start, end) in FUNCTIONS.items():
        require(img.exact(start) == end, f"{name} extent")
        extents[name] = [hex(start), hex(end), end - start]
    controls, equivalent, observed = check_facts(img)
    template = img.read(TEMPLATE, 17)
    # Compact format piece: 0xc0 is the placeholder, then the literal length.
    require(template[:2] == b"\xc0\x0f" and template[2:17] == b"/lt_hashes.json",
            "sidecar template")
    missing = img.read(MISSING, 16)
    require(missing[:1] == b"\x0e" and missing[1:15] == b"missing file: " and missing[15:16] == b"\xc0",
            "missing-file message")
    loc = location(img)
    require(loc["file"].endswith("evm_db.rs") and (loc["line"], loc["column"]) == (189, 67),
            "sidecar read location")
    calls, hits = {}, {}
    for name in FUNCTIONS:
        direct, refs = inventory(img, name)
        if name == "compose":
            # Only the part after the restore returns.
            direct = {t: [s for s in v if int(s, 16) >= 0x434BB54] for t, v in direct.items()}
            direct = {t: v for t, v in direct.items() if v}
            refs = {a: r for a, r in refs.items()
                    if any(int(s, 16) >= 0x434BB54 for s in r["sites"])}
        calls[name] = dict(direct=dict(sorted(direct.items())), rip=dict(sorted(refs.items())))
        found = marker_hits(direct, refs)
        if name == "read_sidecar":
            # The one is_file test is on the sidecar path itself (fact 0x422e76e).
            require(refs.get("0x64e0950", {}).get("sites") == ["0x422e76e"], "sidecar is_file test")
            found = [f for f in found if f != "0x64e0950"]
        hits[name] = found
    require(not any(hits.values()), f"marker or path-shape reference after the restore: {hits}")
    # Positive control: the same scan over the restore body finds its marker tests.
    require(img.exact(0x44681E0) == 0x4468B62, "restore extent")
    control = marker_hits(*inventory(img, "restore", (0x44681E0, 0x4468B62)))
    require({"0x1696b90", "0x64e0950", "0x64e09e0"} <= set(control), f"control {control}")
    require("0x37befd0" in calls["into_hub"]["direct"] and
            len(calls["into_hub"]["direct"]["0x37befd0"]) == 1, "hub fold call")
    require(calls["evm_fold"]["direct"].get("0x4524660") == ["0x37bf00c"], "EVM open call")
    require(hex(GATE) in calls["load"]["rip"], "diagnostic gate read")
    payload = dict(
        target_sha256=base.SHA256,
        capstone=base.cs.__version__,
        extents=extents,
        observed=observed,
        controls=dict(rejected=controls, equivalent_rex_b=equivalent),
        sidecar_template=dict(address=hex(TEMPLATE), bytes=template.hex()),
        missing_file_message=dict(address=hex(MISSING), bytes=missing.hex()),
        sidecar_location=loc,
        calls=calls,
        marker_references=hits,
        marker_scan_control_restore=control,
    )
    text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    print(base.SHA256, "Capstone", base.cs.__version__)
    print(len(extents), "exact FDE extents,", len(FACTS), "instruction facts,", controls,
          "one-bit mutations rejected,", equivalent, "equivalent REX.B encodings")
    print("sidecar", f"{loc['file']}:{loc['line']}:{loc['column']}",
          "template", template.hex())
    print("hub fold call", calls["into_hub"]["direct"]["0x37befd0"],
          "EVM open 0x4524660 at 0x37bf00c")
    print("marker or path-shape references after the restore:", sum(map(len, hits.values())),
          "; control scan of the restore 0x44681e0 finds", control)
    if args.write:
        path.write_text(text)
        print("records.json written")
    else:
        require(path.read_text() == text, "records.json differs; rerun with --write")
        print("records.json matches")


if __name__ == "__main__":
    main()
