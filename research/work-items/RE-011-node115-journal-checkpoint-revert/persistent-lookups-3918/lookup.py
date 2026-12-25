"""Follow every get_mut return through the None branch in JournalEntry::revert."""
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "transient-remove-3918"))
import edges
import replay

v = edges.v
ENTRY = edges.ENTRY
ACCOUNT, STORAGE = 0x5BE2230, 0x5BE2350


def missing(body, off):
    # off points at rel32. One test branches on success and falls through on None.
    i = off + 4
    v.require(body[i:i+4] == bytes.fromhex("4885c00f"), "expected test rax,rax and jcc")
    opcode = body[i+4]
    v.require(opcode in (0x84, 0x85), "unexpected test")
    return i + 9 + (struct.unpack_from("<i", body, i+5)[0] if opcode == 0x84 else 0)


def check(t, directory):
    ref = json.loads((ROOT / "object.json").read_text())["functions"][edges.KEY]
    elf, start, fn = replay.read_image(directory, ref)
    fields = {r["offset"]: r for r in fn["relocations"]}
    calls = {off: STORAGE if off in (376, 1366) else ACCOUNT
             for off, r in fields.items() if "7get_mut17" in r["symbol"]}
    v.require(len(calls) == 15 and list(calls.values()).count(STORAGE) == 2, "lookup count")
    graph = {ENTRY: calls, ACCOUNT: {17: edges.SEED}, STORAGE: {17: edges.SEED}}
    bodies = edges.inspect(t, directory, graph)
    locations = {r["field"]: r for r in replay.compare(t, directory)["locations"]}
    native = t.body(ENTRY)
    linked = replay.data(elf, ".text", start, len(native))
    got = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    paths = []
    for off, dest in calls.items():
        block = missing(native, off)
        v.require(block == missing(linked, off), "None branch differs")
        loc = locations.pop(block + 3)
        v.require(native[block:block+3] == bytes.fromhex("488d3d") and
                  native[block+7:block+9] == bytes.fromhex("ff15"), "missing panic sequence")
        panic = fields[block+9]
        v.require(panic["symbol"].endswith("13unwrap_failed"), "wrong panic")
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(panic["symbol"])
        v.require(got[replay.rel(linked, start, panic)] == sym["st_value"], "linked panic slot")
        edge = v.decode(t, ENTRY, native, panic)
        v.require(edge["slot"] == 0x64DF830 and edge["destination"] == 0x1680C10 and 0x1680C10 in t.frames, "native panic slot")
        # Redirect to the other valid get_mut. It survives ordinary relocation masking.
        alternate = STORAGE if dest == ACCOUNT else ACCOUNT
        changed = bytearray(native)
        struct.pack_into("<i", changed, off, alternate - (ENTRY + off + 4))
        v.require(v.decode(t, ENTRY, changed, fields[off])["destination"] != dest, "swap accepted")
        v.require(not v.compare_tls(bytes.fromhex(fn["hex"]), changed, fn["relocations"])
                  ["unmasked_difference_offsets"], "swap was not masked")
        paths.append(dict(site=hex(ENTRY+off-1), lookup=hex(dest), swapped=hex(alternate),
                          null_test=native[off+4:off+13].hex(), failure=hex(ENTRY+block),
                          block=native[block:block+13].hex(), location=loc["va"],
                          line=loc["target"]["line"], column=loc["target"]["column"],
                          panic_slot=hex(edge["slot"]), panic=hex(edge["destination"])))
    v.require(not locations, "unpaired panic")
    return dict(target=v.TARGET_SHA, builds=2, functions=bodies, missing=paths)


if __name__ == "__main__":
    roots = [Path(d).resolve() for d in sys.argv[1:]]
    v.require(len(set(roots)) == len(roots) == 2, "two builds required")
    target = v.Target()
    a, b = (check(target, d) for d in roots)
    v.require(a == b, "builds disagree")
    print(json.dumps(a, indent=2))
