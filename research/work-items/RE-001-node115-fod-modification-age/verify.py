#!/usr/bin/env python3
"""Read node #115 FodName age code as data, never as executable instructions."""
import re
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from foundation_lsda_call_site import TARGET, TARGET_SHA256, parse_sections, walk_eh_frame


EXPECTED_OFFLINE_LOG_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'Darwin arm64', 'Python 3.14.7', 'e1a6cc9d0d4ea8036c929ef5d640857e99dff502', 'PASS a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301: 7 containing FDEs and 765 instruction rows', 'PASS mtime/clock, recursive listing, own fallback, minimum, and strict caller threshold', 'PASS 2,000,000 bucket endpoints; lowered reciprocal control rejected', 'Tree uses newest successful recursive timestamp: 2.123456', 'Younger root retained: 1.0', 'All future timestamps rejected, including root fallback', '+zsh:67> cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 10.38s', 'test l1_map::tests::small_and_large_entry_operations_match ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test tree_includes_root_and_descendants_and_skips_future_mtimes ... ok', 'test direct_path_uses_real_mtime_and_truncates_submicroseconds ... ok', 'test tree_ages_link_targets_but_does_not_walk_through_directory_links ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test base_debug_structs_and_enums_format_binary_verified_fields ... ok', 'test cid_hex_and_bytes_match_node115_rodata ... ok', 'test guards_enforce_node115_invariants ... ok', 'test api_url_and_build_mode_match_node115_literals ... ok', 'test bucket_guard_and_hour_from_secs_match_node115_bounds ... ok', 'test ema_panics_when_denom_is_zero - should panic ... ok', 'test linked_foundation_micro_crates_compose_cleanly ... ok', 'test runtime_utils_cover_remaining_foundation_subsystems ... ok', 'test short_string_pack_rec_matches_node115_little_endian_contract ... ok', 'test time_unix_day_conversion_and_boundaries ... ok', 'test hybrid_map_changes_shape_only_at_the_entry_thresholds ... ok', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test resolves_the_registered_stream_before_the_date_and_hour ... ok', 'test covers_all_seconds_in_the_observed_hour_helper_domain ... ok', 'test archives_ordered_and_late_observations_in_the_expected_files ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'test partial_record_keeps_successful_writes_before_a_conflict ... ok', 'test builds_fields_and_retains_the_unconsumed_suffix ... ok', 'test reports_distinct_failures_and_leaves_an_unclosed_comment ... ok', 'test year_window_military_zones_and_optional_seconds ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '+zsh:67> cargo test --offline --locked --release --manifest-path src/node115-base/Cargo.toml --test fod_age', '    Finished `release` profile [optimized] target(s) in 6.34s', 'test direct_path_uses_real_mtime_and_truncates_submicroseconds ... ok', 'test tree_ages_link_targets_but_does_not_walk_through_directory_links ... ok', 'test tree_includes_root_and_descendants_and_skips_future_mtimes ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '+zsh:67> cargo clippy --offline --locked --manifest-path src/node115-base/Cargo.toml --test fod_age -- -D warnings', '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.25s', '+zsh:67> git diff --check']

def offline_log_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_TXT_EXACT else 'offline-log.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_txt_exact_mismatch(open(_exact_dir / 'offline-log.txt').read().splitlines()):
        raise AssertionError('offline-log.txt exact mismatch')
    assert __debug__, "run without -O"
    image = (ROOT / TARGET).read_bytes()
    assert sha256(image).hexdigest() == TARGET_SHA256
    sections = {s["name"]: s for s in parse_sections(image)}

    def va(address, n):
        sec, = [s for s in sections.values() if s["type"] != 8
                and s["va"] <= address <= address + n <= s["va"] + s["size"]]
        start = sec["offset"] + address - sec["va"]
        return image[start:start + n]

    def section(name):
        s = sections[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    _, decoded = walk_eh_frame(section(".eh_frame"), sections[".eh_frame"]["va"])
    extents = {
        0x1567C10: 0x1568217, 0x1501F40: 0x15020F0, 0x1505B70: 0x1505CD8,
        0x1565F40: 0x15677FE, 0x5C9C810: 0x5C9CA28, 0x5C84210: 0x5C842D6,
        0x5C842E0: 0x5C843A9,
    }
    ext = {r["entry"]: r["end"] for r in decoded}
    assert all(ext[a] == z for a, z in extents.items())
    slots = {a: (info, t) for a, info, t in iter_unpack("<QQq", section(".rela.dyn"))}

    def target(addr, length, width=4):
        return addr + length + int.from_bytes(va(addr + length - width, width), "little", signed=True)

    def ok(address, expected):
        expected = bytes.fromhex(expected)
        assert va(address, len(expected)) == expected, hex(address)

    assert slots[target(0x1566DE0, 6)] == (8, 0x1567C10)
    assert target(0x1566DEE, 6) == 0x1566F29
    assert target(0x1566E03, 6) == 0x1566FC0

    ok(0x1567C21, "833e01")
    assert target(0x1567C24, 6) == 0x1567EAE
    assert slots[target(0x1567C4B, 6)] == (8, 0x1501F40)
    assert va(target(0x1501F6B, 7), 4) == b"find"
    assert target(0x1501FA6, 5) == 0x15B0450
    assert slots[target(0x1501FF6, 6)] == (8, 0x1536720)
    assert slots[target(0x1567C93, 7)] == (8, 0x1505B70)
    assert target(0x1567E73, 6) == 0x1567F28
    assert slots[target(0x1567EBC, 6)] == slots[target(0x1567EDA, 6)] == (8, 0x1505B70)
    assert target(0x15680A0, 6) == 0x1567F40
    assert target(0x15680AA, 6) == 0x1567F44

    assert slots[target(0x1505B8D, 6)] == (8, 0x5C9C810)
    info, addend = slots[target(0x5C9C99E, 6)]
    assert info & 0xffffffff == 6 and addend == 0
    off = int.from_bytes(section(".dynsym")[(info >> 32)*24:(info >> 32)*24 + 4], "little")
    assert section(".dynstr")[off:off + 7] == b"stat64\0"
    ok(0x1505BBB, "31ff")
    assert target(0x1505BBD, 5) == 0x5C842E0
    clock_info, clock_addend = slots[target(0x5C842ED, 6)]
    assert clock_info & 0xffffffff == 6 and clock_addend == 0
    off = int.from_bytes(section(".dynsym")[(clock_info >> 32)*24:(clock_info >> 32)*24 + 4], "little")
    assert section(".dynstr")[off:off + 14] == b"clock_gettime\0"
    assert target(0x1505BE7, 5) == 0x5C84210
    assert target(0x1505BFA, 6) == 0x1505C8C
    assert va(target(0x1505CBA, 7), 56).startswith(
        b"7fod_age could not convert file mtime to SystemDuration ")
    ok(0x1505C1F, "4869c0d34d621048c1e826")
    factor = int.from_bytes(va(0x1505C22, 4), "little")
    shift = va(0x1505C29, 1)[0]
    assert unpack("<d", va(target(0x1505C32, 8), 8)) == (1_000_000.0,)
    for micros in range(1_000_000):
        lower = 1000 * micros
        # Both endpoints of every bucket suffice because multiplication and shift
        # are nondecreasing over normalized nonnegative nanoseconds.
        assert (lower * factor) >> shift == ((lower + 999) * factor) >> shift == micros
    assert (1000 * (factor - 1)) >> shift != 1

    rows = 0
    for line in (PACKET / "native.txt").read_text().splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)", line)
        if match:
            addr, raw = int(match[1], 16), bytes.fromhex(match[2])
            assert any(a <= addr < addr + len(raw) <= z for a, z in extents.items())
            assert va(addr, len(raw)) == raw, hex(addr)
            rows += 1
    assert rows > 400
    print(f"PASS {TARGET_SHA256}: {len(extents)} containing FDEs and {rows} instruction rows")
    print("PASS mtime/clock, recursive listing, own fallback, minimum, and strict caller threshold")
    print("PASS 2,000,000 bucket endpoints; lowered reciprocal control rejected")


if __name__ == "__main__":
    main()
