"""Compare integrated bucket and diagnostic code, data and dispatch slots to Linux node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

Build = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]

BUCKET = 0x14c2c50
INVALID = 0x1567a50
DISPLAY = 0x14ce760
STRING = 0x14cd3b0
CHAR = 0x14c3e40
ARGS = 0x14c3f60
DATE = 0x1628f50
MESSAGE = 0x14cbdd0
# Target addresses come from the parent instructions or absolute vtable relocations.
ROOTS = [(BUCKET, "last_bucket_start_time"), (INVALID, "invalid_millis"), (DISPLAY, "LimitedDisplay$LT$")]
GOT = {0x64dfff0: (DATE, "from_num_days_from_ce_opt"), 0x64df6a0: (0x1680c30, "unwrap_failed"),
       0x64df4c0: (0x1680cab, "panic_in_cleanup"), 0x64e0a98: (0x1689420, "num3impyNtB9_7Display3fmt"),
       0x64df6e8: (0x141e3a0, "format_inner"), 0x64e0120: (0x1688720, "ArgumentsNtB5_7Display3fmt"),
       0x64df6f0: (0x1680500, "4core3fmt5write")}
LITERALS = {0x4649ca: b"called `Result::unwrap()` on an `Err` value", 0x464cab: b"[...]",
            0x43b857: b"\xc0\x00", 0x433745: b"%from_unix_millis: out-of-range input \xc0\x00"}
METHODS = {24: (STRING, "9write_str"), 32: (CHAR, "10write_char"), 40: (ARGS, "9write_fmt")}
DEBUG = {0: (0x14c4a40, "drop_in_place"), 24: (0x1457040, "Debug")}
DIRECT = {INVALID: "invalid_millis", DISPLAY: "LimitedDisplay", MESSAGE: "anyhow..Error$GT$3msg",
          0x63f0a50: "_Unwind_Resume"}


EXPECTED_ROOTS_EXACT = ['//! Keep the integrated bucket conversion reachable for the offline ThinLTO comparison.', 'use node115_base::bucket_guard::BucketGuard;', 'use node115_base::time::NaiveDateTime;', '', '#[no_mangle]', 'pub fn bucket_timestamp(guard: &BucketGuard) -> NaiveDateTime {', '    guard.last_bucket_start_time()', '}']

def roots_exact_mismatch(value):
    return None if list(value) == EXPECTED_ROOTS_EXACT else 'roots.rs'

EXPECTED_VALIDATION_EXACT = ['0x14c2c50 306 bytes: 275 raw, 0 non-relocation differences', '0x1567a50 120 bytes: 96 raw, 0 non-relocation differences', '0x14ce760 120 bytes: 100 raw, 0 non-relocation differences', '0x14cd3b0 73 bytes: 73 raw, 0 non-relocation differences', '0x14c3e40 251 bytes: 251 raw, 0 non-relocation differences', '0x14c3f60 19 bytes: 11 raw, 0 non-relocation differences', '0x1628f50 378 bytes: 338 raw, 0 non-relocation differences', '0x14cbdd0 110 bytes: rebuilt size 105', 'Rejected mutation at 0x14c2c66: body differs at 0x14c2c50', 'Rejected mutation at 0x464cab: literal or format template', 'Rejected mutation at 0x63fa4a0: vtable header', '0x14c2c50 306 bytes: 275 raw, 0 non-relocation differences', '0x1567a50 120 bytes: 96 raw, 0 non-relocation differences', '0x14ce760 120 bytes: 100 raw, 0 non-relocation differences', '0x14cd3b0 73 bytes: 73 raw, 0 non-relocation differences', '0x14c3e40 251 bytes: 251 raw, 0 non-relocation differences', '0x14c3f60 19 bytes: 11 raw, 0 non-relocation differences', '0x1628f50 378 bytes: 338 raw, 0 non-relocation differences', '0x14cbdd0 110 bytes: rebuilt size 105', 'Rejected mutation at 0x14c2c66: body differs at 0x14c2c50', 'Rejected mutation at 0x464cab: literal or format template', 'Rejected mutation at 0x63fa4a0: vtable header', 'test l1_map::tests::small_and_large_entry_operations_match ... ok', 'test limited_display::tests::propagates_output_and_suffix_write_errors ... ok', 'test limited_display::tests::byte_budget_applies_across_writes_and_marks_exact_exhaustion ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test api_url_and_build_mode_match_node115_literals ... ok', 'test bucket_guard_and_hour_from_secs_match_node115_bounds ... ok', 'test cid_hex_and_bytes_match_node115_rodata ... ok', 'test ema_panics_when_denom_is_zero - should panic ... ok', 'test guards_enforce_node115_invariants ... ok', 'test runtime_utils_cover_remaining_foundation_subsystems ... ok', 'test short_string_pack_rec_matches_node115_little_endian_contract ... ok', 'test time_unix_day_conversion_and_boundaries ... ok', 'test base_debug_structs_and_enums_format_binary_verified_fields ... ok', 'test linked_foundation_micro_crates_compose_cleanly ... ok', 'test hybrid_map_changes_shape_only_at_the_entry_thresholds ... ok', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test resolves_the_registered_stream_before_the_date_and_hour ... ok', 'test covers_all_seconds_in_the_observed_hour_helper_domain ... ok', 'test archives_ordered_and_late_observations_in_the_expected_files ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test builds_fields_and_retains_the_unconsumed_suffix ... ok', 'test year_window_military_zones_and_optional_seconds ... ok', 'test partial_record_keeps_successful_writes_before_a_conflict ... ok', 'test reports_distinct_failures_and_leaves_an_unclosed_comment ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test calendar_parser_consumes_the_entire_input_and_preserves_parse_error_kinds ... ok', 'test milliseconds_drop_submillisecond_precision_and_clamp_before_epoch ... ok', 'test unsigned_millis_reaches_the_last_calendar_day_and_reports_the_original_input ... ok', 'test stored_bucket_uses_saturating_multiplication_before_calendar_conversion ... ok', 'test duration_preserves_the_leap_second_at_the_end_of_a_minute ... ok', 'test fractional_seconds_are_symmetric_across_zero_and_the_second_boundary ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def validation_exact_mismatch(value):
    return None if list(value) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if roots_exact_mismatch((_packet / 'roots.rs').read_text().splitlines()):
        raise SystemExit('roots.rs exact mismatch')
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

_exact_packet_check()

def read_at(image, va, size):
    offset = image.offset(va)
    return image.blob[offset:offset + size]


def prepare(deps, replay="foundation_bucket_replay", crates=("node115_base", "chrono", "anyhow")):
    functions = {}
    for path in sorted(deps.glob(replay + ".*.rcgu.o")):
        if not any("." + crate + "-" in path.name for crate in crates):
            continue
        build = Build(path.read_bytes())
        for name, sec, _ in build.symbols:
            if name in build.functions and sec.startswith(".text"):
                functions[name] = (build, sec)
    return functions


def code_symbol(build, label, section):
    if label == section and section.startswith(".text"):
        name, = [n for n, sec, _ in build.symbols if n in build.functions and sec == section]
        return name
    return label


def symbol_label(name):
    # Local ThinLTO promotion suffixes and Rust disambiguators do not identify an operation.
    return re.sub(r"17h[0-9a-f]{16}E$", "E", name.split(".llvm.")[0])


def plt_import(image, va):
    ins = read_at(image, va, 6)
    require(ins[:2] == b"\xff\x25", "PLT jump")
    slot = va + 6 + struct.unpack_from("<i", ins, 2)[0]
    table = image.named[".rela.plt"]
    for addr, info, _ in struct.iter_unpack("<QQq", read_at(image, table["address"], table["size"])):
        if addr == slot and info & 0xffffffff == 7:
            row = image.named[".dynsym"]["address"] + (info >> 32) * 24
            idx, = struct.unpack("<I", read_at(image, row, 4))
            off = image.offset(image.named[".dynstr"]["address"] + idx)
            return bytes(image.blob[off:image.blob.index(0, off)]).decode()
    raise ValueError("missing PLT import")


def compare_vtable(image, build, va, sec, value, methods):
    header = build.data[sec][value:value + 24]
    require(read_at(image, va, 24) == header, "vtable header")
    entries = {}
    for pos, kind, addend, (name, local_sec, _) in build.operands(sec):
        off = pos - value
        require(off in methods and kind == 1 and addend == 0, "vtable relocation")
        expected, fragment = methods[off]
        require(image.relative().get(va + off) == expected and fragment in name, "vtable method")
        entries[expected] = code_symbol(build, name, local_sec)
    require(len(entries) == len(methods), "missing vtable method")
    return header.hex(), entries


def verify(deps, image):
    functions = prepare(deps)
    queue = {}
    for va, fragment in ROOTS:
        name, = [name for name in functions if fragment in name and "drop_in_place" not in name]
        queue[va] = name
    records = []
    rebuilt = bytearray()
    # The formatter supplies the actual source vtable method symbols. A same-sized
    # write_fmt from another vtable would give an incorrect comparison.
    for va in [BUCKET, INVALID, DISPLAY, STRING, CHAR, ARGS, DATE, MESSAGE]:
        name = queue[va]
        build, section = functions[name]
        body, masks = build.functions[name]
        _, end = image.exact_fde(va)
        target = read_at(image, va, end - va)
        metrics = compare(body, target, masks) if len(body) == len(target) else None
        row = dict(start=va, end=end, symbol=symbol_label(name), source_offset=len(rebuilt), source_size=len(body),
                   target_hex=target.hex(), target_sha256=hashlib.sha256(target).hexdigest(),
                   source_body_sha256=hashlib.sha256(body).hexdigest(), relocations=masks, comparison=metrics)
        records.append(row)
        rebuilt.extend(body)
        if va == MESSAGE:
            continue
        require(metrics and metrics["relocation_qualified"], "body differs at " + hex(va))
        if va == DATE:
            continue
        edges = []
        for pos, kind, addend, (label, sec, value) in build.operands(section):
            require(addend == -4, "unexpected addend")
            dest = va + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            label = code_symbol(build, label, sec)
            edge = dict(offset=pos, target=hex(dest))
            if dest in GOT:
                callee, fragment = GOT[dest]
                require(kind == 9 and fragment in label and image.relative().get(dest) == callee, "GOT target")
                edge["callee"] = hex(callee)
                edge["object_symbol"] = symbol_label(label)
                if callee == DATE:
                    queue[DATE] = label
            elif dest in LITERALS:
                data = LITERALS[dest]
                require(kind == 2 and data == build.data[sec][value:value+len(data)]
                        and data == read_at(image, dest, len(data)), "literal or format template")
                edge["bytes"] = data.hex()
            elif dest in DIRECT:
                require(kind == (2 if dest == DISPLAY else 4) and DIRECT[dest] in label, "direct target")
                edge["object_symbol"] = symbol_label(label)
                if dest == MESSAGE:
                    queue[MESSAGE] = label
                elif dest == 0x63f0a50:
                    require(plt_import(image, dest) == label, "unwind import")
                else:
                    require(queue[dest] == label, "inconsistent source callee")
            elif dest in (0x63fa498, 0x63f8e80):
                require(kind == 2, "vtable reference")
                methods = METHODS if dest == 0x63fa498 else DEBUG
                header, entries = compare_vtable(image, build, dest, sec, value, methods)
                edge.update(header=header, methods={hex(k): symbol_label(v) for k, v in entries.items()})
                if methods is METHODS:
                    queue.update(entries)
            elif dest == 0x63f8dc8:
                location = image.location(dest, image.relative())
                require(kind == 2 and location == ("base/src/bucket_guard.rs", 66, 84), "target panic location")
                length, line, col = struct.unpack_from("<QII", build.data[sec], value+8)
                (pos, kt, ad, (_, pathsec, pathoff)), = build.operands(sec)
                require(kt == 1 and pos == value, "source path relocation")
                path = build.data[pathsec][pathoff+ad:pathoff+ad+length].decode()
                require(path.endswith("/src/bucket_guard.rs"), "source panic location")
                edge.update(target_location=list(location), source_location=["src/bucket_guard.rs", line, col])
            else:
                raise ValueError(f"unexpected destination {dest:#x} at {va:#x}+{pos}")
            edges.append(edge)
        row["bindings"] = edges
    return dict(target_sha256=SHA256, records=records), bytes(rebuilt)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("deps", type=Path, help="release/deps containing the post-ThinLTO ET_REL objects")
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--controls", action="store_true")
    args = ap.parse_args()
    image = load_image()
    results, body = verify(args.deps, image)
    for r in results["records"]:
        m = r["comparison"]
        summary = (f"{m['raw_equal_bytes']} raw, {len(m['non_relocation_difference_offsets'])} non-relocation differences"
                   if m else f"rebuilt size {r['source_size']}")
        print(f"{r['start']:#x} {r['end']-r['start']} bytes: {summary}")
    for name, content in {"records.json": json.dumps(results, indent=2)+"\n", "rebuilt.hex": body.hex()+"\n"}.items():
        if args.save:
            (HERE / name).write_text(content)
        else:
            require((HERE / name).read_text() == content, "replay differs: " + name)
    if args.controls:
        image.blob = bytearray(image.blob)
        for va, msg in [(BUCKET+22, "body differs"), (0x464cab, "literal or format template"),
                        (0x63fa4a0, "vtable header")]:
            off = image.offset(va)
            image.blob[off] ^= 1
            try:
                verify(args.deps, image)
            except ValueError as err:
                require(msg in str(err), "wrong control failure")
                print(f"Rejected mutation at {va:#x}: {err}")
            else:
                raise ValueError(f"missed mutation at {va:#x}")
            finally:
                image.blob[off] ^= 1


if __name__ == "__main__":
    main()
