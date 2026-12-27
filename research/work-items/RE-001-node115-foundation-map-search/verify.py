"""Match the sysroot deque searches emitted for the integrated L1 map in node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-helpers/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

read_at = shared["read_at"]
sha = shared["sha"]
SEARCH = "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by17h"


def check_entry(image):
    start, end = image.exact_fde(0x2dbaf90)
    require(end - start == 995, "entry size")
    require(read_at(image, 0x2dbafbf, 6) == bytes.fromhex("4883f8200f92"), "demotion threshold")
    require(read_at(image, 0x2dbb0fc, 7) == bytes.fromhex("49837f183f0f86"), "promotion threshold")
    call = read_at(image, 0x2dbb0ee, 5)
    require(call[0] == 0xe8 and 0x2dbb0f3 + struct.unpack_from("<i", call, 1)[0] == 0x24c5280,
            "entry search binding")
    return dict(start=start, end=end, sha256=sha(read_at(image, start, end - start)),
                call=0x2dbb0ee, destination=0x24c5280)


def memcmp_slot(image):
    slots = []
    for addr, kind, addend, sym in image.relocations():
        if kind != 6 or addend != 0:
            continue
        row = image.named[".dynsym"]["address"] + sym * 24
        idx, = struct.unpack("<I", read_at(image, row, 4))
        if read_at(image, image.named[".dynstr"]["address"] + idx, 7) == b"memcmp\0":
            slots.append(addr)
    require(slots == [0x64dfb50], "memcmp GLOB_DAT")
    return slots[0]


def bindings_ok(start, target, masks, slot):
    for field in masks:
        pos = field["offset"]
        if start + pos + 4 + struct.unpack_from("<i", target, pos)[0] != slot:
            return False
    return True


EXPECTED_VALIDATION_TXT_EXACT = ['103 rebuilt searches, 153 target FDEs, 58796 bytes', '78 unmasked bodies, 57417 raw equal bytes, 375 verified memcmp fields', 'Rejected changed opcodes and redirected memcmp slots.', '103 rebuilt searches, 153 target FDEs, 58796 bytes', '78 unmasked bodies, 57417 raw equal bytes, 375 verified memcmp fields', 'Rejected changed opcodes and redirected memcmp slots.', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.83s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.99s', 'test demotion_after_removals_waits_for_the_next_entry_lookup ... ok', 'test hit_and_insertion_point_across_every_split ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.21s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.17s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, deps):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    entry = check_entry(image)
    slot = memcmp_slot(image)
    witnesses = defaultdict(list)
    for path in sorted(deps.glob("map_probe-*.foundation_map_replay-*.rcgu.o")):
        build = shared["common"]["Build"](path.read_bytes())
        sections = {name: section for name, section, _ in build.symbols if section}
        for name, (body, masks) in build.functions.items():
            if not name.startswith(SEARCH):
                continue
            operands = list(build.operands(sections[name]))
            require(len(operands) == len(masks), "missing relocation")
            for (pos, kind, addend, (label, _, _)), field in zip(operands, masks):
                require((pos, kind, addend, label) == (field["offset"], 9, -4, "memcmp"), "search import")
            key = (len(body), body[:12])
            require(all(f["offset"] >= 12 for f in masks), "prefix must be unmasked")
            witnesses[key].append((name, body, masks))
    rows, code = [], bytearray()
    base, text = image.text_bytes()
    for start in image.starts:
        end = image.fde_ends[start]
        if not base <= start < end <= base + len(text):
            continue
        candidates = witnesses.get((end - start, text[start - base:start - base + 12]))
        if not candidates:
            continue
        target = text[start - base:end - base]
        valid = []
        for name, body, masks in sorted(candidates):
            result = compare(body, target, masks)
            if result["relocation_qualified"]:
                require(bindings_ok(start, target, masks, slot), "wrong memcmp slot")
                valid.append((name, body, masks, result))
        if not valid:
            continue
        name, body, masks, result = valid[0]
        require(image.exact_fde(start) == (start, end), "FDE boundary")
        require(all(v[1:3] == (body, masks) for v in valid), "ambiguous bytes")
        if masks:
            bad = bytearray(target)
            bad[masks[0]["offset"]] ^= 1
            require(compare(body, bad, masks)["relocation_qualified"]
                    and not bindings_ok(start, bad, masks, slot), "redirect control")
        changed = bytearray(target)
        changed[0] ^= 1
        require(not compare(body, changed, masks)["relocation_qualified"], "opcode control")
        rows.append(dict(start=start, end=end, target_body_sha256=sha(target), source_offset=len(code),
                         source_body_sha256=sha(body), symbols=[v[0] for v in valid], relocations=masks,
                         comparison=result))
        code.extend(body)
    require(any(r["start"] == entry["destination"] and not r["relocations"] for r in rows),
            "missing entry search")
    print(f"{sum(map(len, witnesses.values()))} rebuilt searches, {len(rows)} target FDEs, {len(code)} bytes")
    print(sum(not r["relocations"] for r in rows), "unmasked bodies,",
          sum(r["comparison"]["raw_equal_bytes"] for r in rows), "raw equal bytes,",
          sum(len(r["relocations"]) for r in rows), "verified memcmp fields")
    print("Rejected changed opcodes and redirected memcmp slots.")
    return dict(target_sha256=SHA256, entry=entry, memcmp_slot=slot, records=rows), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.deps)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
