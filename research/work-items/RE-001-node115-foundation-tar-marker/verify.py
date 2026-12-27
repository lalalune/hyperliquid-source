"""Compare the post-ThinLTO marker call, its formatters and all relocation targets."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-node115-foundation-tar-marker #3906', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Python 3.12.3', 'bash research/work-items/RE-001-node115-foundation-tar-marker/build.sh', "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x4468b70 {'bytes': 167, 'raw_equal_bytes': 128, 'relocation_bytes': 40, 'non_relocation_bytes': 127, 'equal_non_relocation_bytes': 127, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [15, 16, 17, 18, 27, 28, 29, 30, 39, 40, 41, 51, 52, 53, 54, 65, 66, 67, 68, 82, 83, 84, 85, 91, 92, 93, 94, 124, 125, 126, 127, 155, 156, 157, 158, 163, 164, 165, 166], 'non_relocation_difference_offsets': []}", 'python3 -B -m unittest -v tests.test_foundation_tar_marker_115', 'test_addend_and_extent (tests.test_foundation_tar_marker_115.TarMarker.test_addend_and_extent) ... ok', 'test_data_and_format (tests.test_foundation_tar_marker_115.TarMarker.test_data_and_format) ... ok', 'test_displacements_and_unmasked_bytes (tests.test_foundation_tar_marker_115.TarMarker.test_displacements_and_unmasked_bytes) ... ok', 'test_entire_window (tests.test_foundation_tar_marker_115.TarMarker.test_entire_window) ... ok', '', '----------------------------------------------------------------------', 'Ran 4 tests in 0.271s', '', 'OK', 'cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml', 'test fu::tests::successful_attempt_is_made_once ... ok', 'test fu::tests::marker_preserves_directory_spelling_and_discards_the_error ... ok', '160 passed, 0 failed across 530 output lines']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))
Build, compare, require, read, load_image = (
    shared[k] for k in ("Build", "compare", "require", "read_at", "load_image")
)
START, END = 0x4468B70, 0x4468C17
RUST = "rustc 1.95.0 (59807616e 2026-04-14)"
# ELF VAs of the ten references in the captured call site, in operand order.
DEST = (0x43CD590, 0x648B938, 0x46DD7F0, 0x43AA84, 0x64DF6E8,
        0x63FC108, 0x64E09E0, 0x64DF4A0, 0x64DF4A0, 0x63F0A50)
SLOTS = {0x64DF6E8: 0x141E3A0, 0x64E09E0: 0x1505A50,
         0x64DF4A0: 0x635DE30, 0x64DF720: 0x167FA70}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def displacement(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def check(image, source, relocations):
    require(image.exact_fde(START) == (START, END), "marker FDE")
    target = read(image, START, END - START)
    result = compare(source, target, relocations)
    require(result["relocation_qualified"], "non-relocation difference")
    for field, dest in zip(relocations, DEST, strict=True):
        require(field["addend"] == -4, "relative addend")
        require(displacement(target, START, field["offset"]) == dest, "redirected operand")
    links = image.relative()
    for slot, function in SLOTS.items():
        require(links.get(slot) == function, "GOT binding")
    require(shared["plt_import"](image, DEST[-1]) == "_Unwind_Resume", "unwind PLT")
    require(links.get(DEST[1]) == 0x7d2298 and read(image, DEST[1]+8, 8) == struct.pack("<Q", 12)
            and read(image, 0x7d2298, 12) == b"TAR_COMPLETE", "marker string")
    require(read(image, DEST[3], 5) == b"\xc0\x01/\xc0\0", "separator template")
    require(image.location(DEST[5], links) == ("base/src/fu.rs", 256, 23), "target Location")
    return target, result


def pointee(build, section, offset, length):
    pos, kind, add, (_, ref, value) = next(r for r in build.operands(section) if r[0] == offset)
    require(kind == 1, "absolute data reference")
    return build.data[ref][value+add:value+add+length]


def rebuild(image, obj):
    build = Build(obj)
    name, = [s for s in build.functions if "17mark_tar_complete" in s]
    source, masks = build.functions[name]
    target, result = check(image, source, masks)
    edges = []
    for (off, kind, add, (label, sec, pos)), dest in zip(
            build.operands(".text." + name), DEST, strict=True):
        row = dict(offset=off, symbol=label, destination=hex(dest))
        if dest in (DEST[0], DEST[2]):
            require(kind == 2 and sec.startswith(".text.") and pos == 0, "Display reference")
            raw = build.data[sec]
            require(image.exact_fde(dest) == (dest, dest+len(raw)), "formatter extent")
            captured = read(image, dest, len(raw))
            (p, k, a, (symbol, _, _)), = build.operands(sec)
            require((p, k, a) == (len(raw)-4, 9, -4) and symbol.endswith("9Formatter3pad")
                    and displacement(captured, dest, p) == 0x64df720, "pad dispatch")
            require(raw[:p] == captured[:p], "Display layout")
            row.update(formatter=raw.hex(), captured=captured.hex(), pad_offset=p)
        elif dest == DEST[1]:
            require(kind == 2 and build.data[sec][pos+8:pos+16] == struct.pack("<Q", 12)
                    and pointee(build, sec, pos, 12) == b"TAR_COMPLETE", "source marker")
        elif dest == DEST[3]:
            require(kind == 2 and build.data[sec][pos:pos+5] == read(image, dest, 5), "source template")
        elif dest == DEST[5]:
            size, line, col = struct.unpack_from("<QII", build.data[sec], pos+8)
            path = pointee(build, sec, pos, size).decode()
            require(kind == 2 and path == "fu.rs", "source Location")
            row.update(source_location=[path, line, col], target_location=["base/src/fu.rs", 256, 23])
        elif dest == DEST[-1]:
            require(kind == 4 and label == "_Unwind_Resume", "unwind relocation")
        else:
            token = {DEST[4]: "12format_inner", DEST[6]: "6ensure6ensure", DEST[7]: "_rjem_sdallocx"}[dest]
            require(kind == 9 and token in label, "GOT symbol")
            row["referent"] = hex(SLOTS[dest])
        edges.append(row)
    record = dict(start=START, end=END, source_offset=0, source_body_sha256=sha(source),
                  target_body_sha256=sha(target), target_hex=target.hex(), symbol=name,
                  comparison=result, relocations=masks, edges=edges)
    return dict(sha256=shared["SHA256"], compiler=RUST, records=[record]), source


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("object", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUST, "compiler")
    doc, raw = rebuild(load_image(), args.object.read_bytes())
    for file, text in [("records.json", json.dumps(doc, indent=2)+"\n"), ("rebuilt.hex", raw.hex()+"\n")]:
        if args.save:
            (HERE/file).write_text(text)
        else:
            require((HERE/file).read_text() == text, "replay differs: " + file)
    print(doc["sha256"], hex(START), doc["records"][0]["comparison"])
