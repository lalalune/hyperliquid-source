"""RE-009: #115 sidecar reader 0x422e730 behind lt_hashes.json (all arms and error texts).

Static only: checks the SHA-256, reads the ELF and never runs it. Reuses the ELF
reader and fact checker of RE-009-node115-restore-publication-staging. A plain run
must reproduce records.json byte for byte; --write regenerates it.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-restore-publication-staging"))
import verify as base  # noqa: E402

require, TEXT = base.require, base.TEXT

# Exact FDE extents: the reader and the four error wrappers it calls.
FUNCTIONS = {
    "reader": (0x422E730, 0x422EAB5),
    "rmp_error": (0x422EAC0, 0x422EB63),
    "read_to_string_error": (0x422EB70, 0x422EBE3),
    "json_error": (0x422EBF0, 0x422ECB5),
    "read_error": (0x422ECC0, 0x422ED33),
}

FACTS = {
    # Entry: result pointer, owned path, is_file gate.
    0x422E74D: (TEXT, "mov rbx, rdi"),
    0x422E758: ("slot", 0x64E0948, 0x1500C10),
    0x422E76E: ("slot", 0x64E0950, 0x1500D20),
    0x422E776: (TEXT, "je 0x422e786"),
    # Not a regular file: format "{}" over the nested "missing file: {}" arguments,
    # then the String error constructor, tag 1.
    0x422E78B: ("lea", "rax", 0x41D5360),
    0x422E797: ("lea", "rax", 0x446B15),
    0x422E7BA: ("lea", "rax", 0x41CA900),
    0x422E7C9: ("lea", "rsi", 0x43B857),
    0x422E7DD: ("slot", 0x64DF6E8, 0x141E3A0),
    0x422E7E8: (TEXT, "call 0x43030c0"),
    0x422E7ED: (TEXT, "jmp 0x422e915"),
    # Extension: a components record {path, prefix tag 6, front 1, back 2, root}.
    0x422E77D: (TEXT, "cmp byte ptr [r14], 0x2f"),
    0x422E804: (TEXT, "mov byte ptr [rsp + 0x90], 6"),
    0x422E80C: (TEXT, "mov byte ptr [rsp + 0xba], al"),
    0x422E813: (TEXT, "mov word ptr [rsp + 0xb8], 0x201"),
    0x422E82A: ("slot", 0x64E0938, 0x5CAB560),
    0x422E830: (TEXT, "cmp byte ptr [rsp + 0x20], 9"),
    0x422E845: (TEXT, "cmp rax, 2"),
    0x422E84B: (TEXT, "cmp word ptr [rcx], 0x2e2e"),
    0x422E86C: (TEXT, "cmp byte ptr [rcx - 2], 0x2e"),
    0x422E875: (TEXT, "test rsi, rsi"),
    0x422E880: ("lea", "rdx", 0x7C95C0),
    0x422E887: (TEXT, "mov ecx, 3"),
    0x422E88C: (TEXT, "call 0x159fca0"),
    0x422E893: (TEXT, "je 0x422e8d8"),
    # rmp arm: std::fs::read::inner, then the rmp decoder.
    0x422E8A7: ("slot", 0x64E09B8, 0x5CA4D50),
    0x422E8C3: (TEXT, "jno 0x422e9bb"),
    0x422E8D1: (TEXT, "call 0x422ecc0"),
    0x422E9DC: (TEXT, "mov byte ptr [rsp + 0x40], 1"),
    0x422E9E1: (TEXT, "mov word ptr [rsp + 0x42], 0x20"),
    0x422E9F7: (TEXT, "call 0x3332c00"),
    0x422E9FC: (TEXT, "cmp dword ptr [rsp + 0x80], 1"),
    0x422EA29: (TEXT, "call 0x422eac0"),
    # Other extensions: std::fs::read_to_string::inner, then the JSON decoder.
    0x422E8EA: ("slot", 0x64E09C0, 0x5CA4940),
    0x422E906: (TEXT, "jno 0x422e949"),
    0x422E910: (TEXT, "call 0x422eb70"),
    0x422E97A: (TEXT, "call 0x3ef1790"),
    0x422E987: (TEXT, "cmp dword ptr [rsp + 0x80], 1"),
    0x422E99D: (TEXT, "call 0x422ebf0"),
    # Result: tag 1 with the error at +8, or tag 0 with 8 + 0x1828 value bytes.
    0x422E915: (TEXT, "mov qword ptr [rbx + 8], rax"),
    0x422E919: (TEXT, "mov qword ptr [rbx], 1"),
    0x422EA43: (TEXT, "lea rdi, [rbx + 0x10]"),
    0x422EA47: (TEXT, "mov edx, 0x1828"),
    0x422EA4C: (TEXT, "call qword ptr [rip + 0x22b0ab6]"),
    0x422EA52: (TEXT, "mov qword ptr [rbx + 8], r12"),
    0x422EA56: (TEXT, "mov qword ptr [rbx], 0"),
    # Wrappers: (path, error) arguments, the anyhow format entry 0x43034f0.
    0x422EAE0: ("load", "rax", 0x64E0A40, 0x5C3EE30),
    0x422EAEC: ("lea", "rdi", 0x438861),
    0x422EAF8: (TEXT, "call 0x43034f0"),
    0x422EB95: ("load", "rax", 0x64DF4B0, 0x5CA84B0),
    0x422EBA1: ("lea", "rdi", 0x43AA89),
    0x422EBAD: (TEXT, "call 0x43034f0"),
    0x422EBBA: (TEXT, "call 0x4232440"),
    0x422EC14: ("load", "rax", 0x64E01A8, 0x5C54B60),
    0x422EC20: ("lea", "rdi", 0x434554),
    0x422EC2C: (TEXT, "call 0x43034f0"),
    0x422EC66: (TEXT, "mov esi, 0x28"),
    0x422ECE5: ("load", "rax", 0x64DF4B0, 0x5CA84B0),
    0x422ECF1: ("lea", "rdi", 0x43DBE3),
    0x422ECFD: (TEXT, "call 0x43034f0"),
    0x422ED0A: (TEXT, "call 0x4232440"),
}

# Compact format templates: a length-prefixed literal, then 0xc0 (one argument)
# followed by the length of the next literal.
TEMPLATES = {
    0x446B15: b"\x0emissing file: \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x43DBE3: b"\x06read: \xc0\x02: \xc0\x00",
    0x438861: b"\x10rmp_from_slice: \xc0\x02: \xc0\x00",
    0x43AA89: b"\x10read_to_string: \xc0\x02: \xc0\x00",
    0x434554: b"\x16serde_json::from_str: \xc0\x02: \xc0\x00",
    0x7C95C0: b"rmp",
}
# Display entries used as arguments: String (path) and the three error types.
DISPLAY = {0x41D5360: "4889f0488b7708488b5710"}
LOAD_SITE = 0x38C2749
# node115_abci::lt_hash::LtHashes: three records of two u64 counters and 2,048 bytes.
LT_HASH_BYTES = 2048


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


def branch_sites(img, name):
    """Every direct call target and every RIP reference of one body."""
    start, end = FUNCTIONS[name]
    calls, refs = {}, {}
    for ins in img.sweep(start):
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            calls.setdefault(ins.op_str, []).append(hex(ins.address))
        address = base.rip(ins)
        if address is not None:
            refs.setdefault(hex(address), []).append(hex(ins.address))
    return dict(sorted(calls.items())), dict(sorted(refs.items()))


def direct_callers(img, target):
    """rel32 calls to target that start a decoded instruction inside an FDE."""
    text = img.sec[".text"]
    start = text["address"]
    data = img.read(start, text["size"])
    found, pos = [], data.find(b"\xe8")
    while pos != -1 and pos + 5 <= len(data):
        pc = start + pos
        if pc + 5 + int.from_bytes(data[pos + 1:pos + 5], "little", signed=True) == target:
            extent = img.fde(pc)
            if extent and any(i.address == pc for i in img.sweep(extent[0])):
                found.append(hex(pc))
        pos = data.find(b"\xe8", pos + 1)
    return found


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
    templates = {}
    for address, data in TEMPLATES.items():
        require(img.read(address, len(data)) == data, f"template {address:#x}")
        names = ["{0x446b15}"] if address == 0x43B857 else ["{path}", "{error}"][:data.count(0xC0)]
        text = base.render(data, names) if data[-1:] == b"\0" else data.decode()
        templates[hex(address)] = [data.hex(), text]
    for address, raw in DISPLAY.items():
        require(img.read(address, len(raw) // 2).hex() == raw, f"display {address:#x}")
    # The value copied on success is the decoder's 8-byte head plus 0x1828 bytes.
    value_bytes = 8 + 0x1828
    require(value_bytes == 3 * (8 + 8 + LT_HASH_BYTES), "LtHashes size")
    bodies = {name: dict(zip(("calls", "rip"), branch_sites(img, name))) for name in FUNCTIONS}
    # Each wrapper formats once through 0x43034f0; only the io::Error ones drop through 0x4232440.
    for name in ("rmp_error", "read_to_string_error", "json_error", "read_error"):
        require(bodies[name]["calls"].get("0x43034f0") is not None and
                len(bodies[name]["calls"]["0x43034f0"]) == 1, f"{name} format call")
    callers = direct_callers(img, FUNCTIONS["reader"][0])
    require(hex(LOAD_SITE) in callers, "load call site")
    payload = dict(
        target_sha256=base.SHA256,
        capstone=base.cs.__version__,
        extents=extents,
        observed=observed,
        controls=dict(rejected=controls, equivalent_rex_b=equivalent),
        templates=templates,
        value_bytes=value_bytes,
        bodies=bodies,
        reader_direct_callers=callers,
    )
    text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    print(base.SHA256, "Capstone", base.cs.__version__)
    print(len(extents), "exact FDE extents,", len(FACTS), "instruction facts,", controls,
          "one-bit mutations rejected,", equivalent, "equivalent REX.B encodings")
    print(len(templates), "templates; success value", value_bytes, "bytes = 3 x (16 + 2048)")
    print("direct callers of 0x422e730:", ", ".join(callers))
    if args.write:
        path.write_text(text)
        print("records.json written")
    else:
        require(path.read_text() == text, "records.json differs; rerun with --write")
        print("records.json matches")


if __name__ == "__main__":
    main()
