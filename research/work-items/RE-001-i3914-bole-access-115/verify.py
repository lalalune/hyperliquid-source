"""RE-001 #3914. Interpret two BOLE checks in Linux x86-64 #115 as data."""
import argparse
import itertools
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACCESS, SIMULATE = 0x451D1C0, 0x55DEFD0
TREE, RING = 0x35BF460, 0x4556410
STATE = cpu.HEAP_BASE
CONTEXT, ROW = STATE + 0x1000, STATE + 0x2000


def require(test, detail):
    if not test:
        raise cpu.EvidenceError(str(detail))


class Proceed(Exception):
    """The gate passed. Do not interpret the subsequent simulation."""


class GateMachine(cpu.Machine):
    def step(self, row):
        if row.va == 0x55DF078:
            raise Proceed
        return super().step(row)


def machine(image, patches, lookup):
    m = GateMachine(image, patches)
    m.real = {TREE, RING}
    # Only the first pointer is the Exchange. Other references are readable
    # zero fixtures for inputs saved by the simulation prologue.
    m.memory.put_bytes(CONTEXT, struct.pack("<6Q", STATE,
                       *(CONTEXT + i * 256 for i in range(1, 6))))
    m.memory.write(ROW + (0x798 if lookup == TREE else 0), 8, 42)
    return m


def interpret(m, lookup, op, flags, amount):
    mem = m.memory
    mem.put_bytes(STATE + 0x7BA, bytes((flags >> n) & 1 for n in range(4)))
    count = int(amount >= 0)
    capacity = 1 << 63 if lookup == TREE else 1
    mem.put_bytes(STATE + 0x6C8, struct.pack("<4Q", capacity, ROW, 0, count))
    if lookup == TREE:
        mem.write(ROW + 0x7F2, 2, count)
    mem.write(ROW + (0x48 if lookup == TREE else 0x50), 8, max(amount, 0))
    m.seen.clear()
    status = m.run(ACCESS, {cpu.RDI: CONTEXT + 256, cpu.RSI: op, cpu.RDX: 0,
                            cpu.RCX: 42, cpu.R8: STATE + 0x670}) & 255
    searches = m.seen & {RING, TREE}
    require(searches <= {lookup}, searches)
    m.seen.clear()
    try:
        result = m.run(SIMULATE, {cpu.RDI: CONTEXT, cpu.RSI: op})
    except Proceed:
        passed = 1
    else:
        require(result == 0 and 0x55E12E6 in m.seen, "unexpected denial exit")
        passed = 0
    require(not (m.seen & {TREE, RING}), "simulation gate read the map")
    return status, int(bool(searches)), passed


def vectors(image, patches=None):
    machines = [(machine(image, patches, lookup), lookup) for lookup in (TREE, RING)]
    rows = []
    for inputs in itertools.product(range(4), range(16), (-1, 0, 1, 2**64 - 1)):
        tree, ring = (interpret(m, lookup, *inputs) for m, lookup in machines)
        require(tree == ring, (inputs, tree, ring))
        rows.append(inputs + tree)
    return rows


def user_state_jumps(image):
    # This selector is a distinct input, not assumed to use the access tags.
    table = 0x60920C
    targets = (0x2BB8E9D, 0x2BB7BCC, 0x2BB8EAD, 0x2BB8EEF)
    offsets = struct.unpack_from("<4i", image.blob, image.offset(table))
    require(tuple(table + x for x in offsets) == targets, hex(table))
    start, end = image.exact_fde(0x2BB7270)
    require(end - start == 9763 and all(start <= t < end for t in targets), hex(start))
    print("user state table", hex(table), *map(hex, targets))
    for entry in (0x2BB80A8, 0x2BB81D0, 0x2BB8779, 0x2BB8801, 0x2BB8BF6, 0x2BB8E89):
        for index, target in enumerate(targets):
            m = cpu.Machine(image)
            m.regs[cpu.RDX] = CONTEXT
            m.regs[cpu.RSP] = cpu.STACK_TOP - 0x1000
            m.memory.write(CONTEXT + 0x59, 1, index)
            # Isolate the selector spill and each consumer. Do not presume
            # that all four selectors reach every consumer in the parent.
            pc = 0x2BB7362
            for _ in range(2):
                pc = m.step(cpu.decode(m.read_code, pc))
            require(pc == 0x2BB736A, "bad spill end")
            m.regs[cpu.RAX] = cpu.POISON
            pc = entry
            for _ in range(4):
                pc = m.step(cpu.decode(m.read_code, pc))
            jump = cpu.decode(m.read_code, pc)
            require(jump.op == "jmpi" and m.step(jump) == target, (hex(pc), index))
        print("checked 4 selectors at", hex(pc))


EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0x451d1c0 0x451d2fe 318', 'FDE 0x55defd0 0x55e16ca 9978', 'jump table 0x7d36f8 0x451d1d8 0x451d211 0x451d1ea 0x451d1f8', 'jump table 0x927af8 0x55df06b 0x55df061 0x55df061 0x55df06b', 'user state table 0x60920c 0x2bb8e9d 0x2bb7bcc 0x2bb8ead 0x2bb8eef', 'checked 4 selectors at 0x2bb80ba', 'checked 4 selectors at 0x2bb81e2', 'checked 4 selectors at 0x2bb878b', 'checked 4 selectors at 0x2bb8813', 'checked 4 selectors at 0x2bb8c08', 'checked 4 selectors at 0x2bb8e9b', 'decoder patch 0x55df064 0x75 -> 0x74 changed 128', 'decoder patch 0x55df073 0x85 -> 0x84 changed 128', 'decoder patch 0x451d1e7 0x74 -> 0x75 changed 32', 'decoder patch 0x451d24c 0x5 -> 0x4 changed 32', 'decoder patch 0x451d2dd 0x48 -> 0x40 changed 8', '256 vectors agree for both layouts', 'Python 3.14.10', 'rustc 1.95.0 (59807616e 2026-04-14)', 'l1-shared', 'test agent_tracker::tests::unit_lifecycle_and_wire_interop ... ok', 'test agent_wire::tests::unit_roundtrip_and_errors ... ok', 'test decimal_scaler::tests::extreme_binary_exponents_do_not_overflow_or_spin ... ok', 'test nonce_set::admit_index_tests::admit_returns_the_index_after_trimming_the_oldest ... ok', 'test system_address::tests::bounds ... ok', 'test utils::tests::a_unique_id_with_path_separators_cannot_escape_the_staging_dir ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test decimal_scaler_modes_tolerant_threshold_and_bounds ... ok', 'test decimal_wrappers_w1_w2_w3_w4_and_f64_edge_cases ... ok', 'test target_sha256_and_state_guard_exact_boundaries ... ok', 'test hyperliquidity_seed_validation_order_and_hype_exemption ... ok', 'test hyperliquidity_tick_ladder_cost_and_band_boundaries ... ok', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test named_agent_cap_only_exempts_the_three_inline_nonce_keys ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test integration_constants_helpers_and_agent_wire_roundtrip ... ok', 'test replay_all_node115_agent_tracker_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test from_ymd_hms_nano_boundary_years_and_validation ... ok', 'test integration_with_agent_erase_and_hex_address ... ok', 'test replay_all_node115_emulated_vectors ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test both_overflow_stages_skip_force_but_even_a_miss_initializes ... ok', 'test only_present_caps_force_before_the_name_exception ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test emulated_price_tick_matches_node115 ... ok', 'test emulated_nonce_expanded_matches_node115 ... ok', 'test emulated_funding_cost_matches_node115 ... ok', 'test emulated_nonce_set_check_matches_node115 ... ok', 'test emulated_market_cap_band_matches_node115 ... ok', 'test emulated_chain_ext_matches_node115 ... ok', 'test emulated_simulate_panic_gate_matches_node115 ... ok', 'test emulated_decimal_scaler_matches_node115 ... ok', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test access_and_simulation_match_both_reserve_layouts ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test gate_record_comparison_rejects_an_inverted_or_shifted_gate ... ok', 'test gated_tag3_selector_fires_only_for_mainnet ... ok', 'test gated_static_0x64fdbb0_is_sorted_and_extends_the_mainnet_set ... ok', 'test gated_selector_matches_the_binary_derived_gate_records ... ok', 'test packet_comparison_rejects_a_one_byte_change ... ok', 'test wrapper_selector_0x46f40b0_differs_from_0x46f3fc0_only_for_mainnet ... ok', 'test rust_sets_equal_the_binary_derived_packet_contents ... ok', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test clock_to_unix_millis_handles_extreme_years_without_overflow_or_wrap ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test decimal_scaler_modes_and_wrappers_match_node115_rules ... ok', 'test chain_ext_dispatches_all_4_chains_and_sorted_privileged_sets ... ok', 'test agent_erase_state_reexport_works_cleanly ... ok', 'test f64_to_decimal_matches_0x5c43c60_and_0x43099f0 ... ok', 'test hyperliquidity_tick_ladder_cost_and_seed_validation ... ok', 'test nonce_ring_enforces_precedence_bounds_pending_eviction_and_19_expanded_addresses ... ok', 'test f64_to_decimal_clamp_checks_zero_quotient_before_rounding ... ok', 'test nonce_set_deserialization_and_state_guards_enforce_node115_invariants ... ok', 'test utils_sha256_keccak256_and_hard_link_and_replace_match_node115 ... ok', 'test nonce_set_validates_past_the_initial_messagepack_reserve ... ok', 'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test expanded_window_table_equals_the_target_constants ... ok', 'test check_vectors_match_target_0x4228080 ... ok', 'test persistent_sequences_match_target_0x4228310 ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', 'test repeated_key_keeps_first_position ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test bucket_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s', 'test scale_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'action-dispatch handler_admission', 'test borrow_lend::bole_user_rejection_skips_even_an_invalid_global_period ... ok', 'test borrow_lend::bole_string_sentinel_precision_and_corrupt_referents ... ok', 'test borrow_lend::bole_matches_both_interpreted_entry_forms_and_window_writes ... ok', 'test result: ok. 118 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s', 'l1_shared_inventory.py --live at abef5b56884', 'owner changed: 0x28ad910 none -> l1-shared; 0x28aeac0 none -> l1-shared; 0x28b2f10 none -> l1-shared; 0x2bb68e0 none -> l1-shared; 0x2d9b800 none -> foundation; 0x3cc0bb0 none -> foundation; 0x53d6b30 none -> exchange; 0x5490660 none -> l1-shared;', 'registered under l1-shared, not in the table:', 'owned, still without a window: 0x28b02b0 0x28b1ab0 0x2bb52a0 0x2bb7270 0x2c62820 0x3be7200 0x55defd0 0x55e16d0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=DIGEST)
    print("Linux x86-64 node #115", DIGEST)
    for start, end in ((ACCESS, 0x451D2FE), (SIMULATE, 0x55E16CA)):
        require(image.exact_fde(start) == (start, end), hex(start))
        print("FDE", hex(start), hex(end), end - start)
    for va, expected in (
        (0x7D36F8, (0x451D1D8, 0x451D211, 0x451D1EA, 0x451D1F8)),
        (0x927AF8, (0x55DF06B, 0x55DF061, 0x55DF061, 0x55DF06B)),
    ):
        offsets = struct.unpack_from("<4i", image.blob, image.offset(va))
        targets = tuple(va + offset for offset in offsets)
        require(targets == expected, hex(va))
        print("jump table", hex(va), *map(hex, targets))

    user_state_jumps(image)
    reference = vectors(image)
    for va, old, new in (
        (0x55DF064, 0x75, 0x74), (0x55DF073, 0x85, 0x84),
        (0x451D1E7, 0x74, 0x75), (0x451D24C, 5, 4), (0x451D2DD, 0x48, 0x40),
    ):
        require(image.blob[image.offset(va)] == old, hex(va))
        altered = vectors(image, {va: new})
        changed = sum(a != b for a, b in zip(reference, altered, strict=True))
        require(changed, ("undetected patch", hex(va)))
        print("decoder patch", hex(va), hex(old), "->", hex(new), "changed", changed)

    output = "operation\tflags\tliquidity\tstatus\tlookup\tsimulate\n"
    output += "".join("\t".join(map(str, row)) + "\n" for row in reference)
    path = HERE / "vectors.tsv"
    if args.write:
        path.write_text(output)
    require(path.read_bytes() == output.encode(), "stale vectors.tsv")
    print(len(reference), "vectors agree for both layouts")


if __name__ == "__main__":
    main()
