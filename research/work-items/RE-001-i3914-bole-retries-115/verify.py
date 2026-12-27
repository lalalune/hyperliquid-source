"""Interpret the retry wrapper of node #115 with supplied maximums and inner results."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x2BB52A0
OUTPUT, USER, INPUT = (cpu.HEAP_BASE + k for k in (0, 512, 1024))


def require(condition, message):
    if not condition:
        raise cpu.EvidenceError(message)


class Retry(cpu.Machine):
    maximum = 0x2BBA100
    reserve = 0x2BB55D4
    join = 0x2BB598A
    marker = cpu.RCX
    copies = {0x2BB59B0: 255, 0x2BB680C: 272}

    def step(self, row):
        reg, mem = self.regs, self.memory
        if row.va == 0x2BB54AB:
            require(row.target == self.maximum and reg[cpu.RSI] == USER, "maximum call")
            base = self.bases[self.iteration]
            self.lookups += 1
            out = reg[cpu.RDI]
            mem.write(out, 1, int(base < 0))
            mem.write(out + 1, 1, -base if base < 0 else 0)
            mem.write(out + 8, 8, max(base, 0))
            return row.next
        if row.va == self.reserve:
            # Supplying tags bypasses accounting. Otherwise follow the reserve search.
            self.quantities.append(reg[cpu.R14])
            if self.tags is not None:
                reg[cpu.R15] = self.tags[self.iteration]
                reg[self.marker] = 21 + self.iteration
                return self.join
        if row.va == self.join:
            self.iteration += 1
        if row.va in self.copies:
            size = reg[cpu.RDX]
            require(size == self.copies[row.va], "payload size")
            mem.copy(reg[cpu.RDI], reg[cpu.RSI], size)
            return row.next
        return super().step(row)

    def evaluate(self, supplied, bases, tags, setup=None):
        self.bases, self.tags = bases, tags
        self.iteration = self.lookups = 0
        self.quantities = []
        self.memory.reset(2048)
        self.memory.put_bytes(USER, bytes(80))
        self.memory.put_bytes(INPUT, struct.pack("<QQ", int(supplied is not None), supplied or 0) + bytes(72))
        if setup is not None:
            setup(self.memory)
        result = self.run(ENTRY, {cpu.RDI: OUTPUT, cpu.RSI: USER, cpu.RDX: INPUT})
        require(result == OUTPUT, "output pointer")
        return (self.lookups, self.quantities, self.memory.read(OUTPUT, 8), self.memory.read(OUTPUT+8, 1))


def cases():
    for amount in (0, 1, (1 << 53) + 1, (1 << 64) - 1):
        for tag in (0, 2, 3):
            yield amount, [1, 2, 3], [tag, 3, 3]
    for bases in ([10000, 20000, 30000], [0, 1, 9], [1, 100, 101],
                  [2**53+1, 2**53+3, 2**53+5], [2**63-1, 2**63, 2**63+1],
                  [2**64-1]*3, [-8, 123, 456], [123, -9, 789], [-1, -2, -3]):
        for tags in ([0, 3, 3], [2, 3, 3], [3, 0, 3], [3, 2, 3],
                     [3, 3, 0], [3, 3, 2], [3, 3, 3]):
            yield None, bases, tags


def vectors(image, patches=None):
    m = Retry(image, patches)
    rows = ["request\tbases\ttags\tlookups\tquantities\tfinal_tag\tmarker"]

    def join(seq):
        return ",".join(map(str, seq)) or "-"

    for amount, bases, tags in cases():
        lookups, quantities, tag, marker = m.evaluate(amount, bases, tags)
        request = "-" if amount is None else str(amount)
        rows.append(f"{request}\t{join(bases)}\t{join(tags)}\t{lookups}\t{join(quantities)}\t{tag}\t{marker}")
    return "\n".join(rows) + "\n"


EXPECTED_OFFLINE_LOG_EXACT = ['node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x2bb52a0..0x2bb68d6 75 vectors, factor ceiling 1.01', '0x2bb59f5 changed 35 vectors', '0x2bb59e4 changed 49 vectors', '0x2bb5365 changed 32 vectors', '0x2bb5383 changed 28 vectors', 'rustc 1.95.0 (59807616e 2026-04-14)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.07s', 'running 6 tests', 'test agent_wire::tests::unit_roundtrip_and_errors ... ok', 'test agent_tracker::tests::unit_lifecycle_and_wire_interop ... ok', 'test decimal_scaler::tests::extreme_binary_exponents_do_not_overflow_or_spin ... ok', 'test system_address::tests::bounds ... ok', 'test nonce_set::admit_index_tests::admit_returns_the_index_after_trimming_the_oldest ... ok', 'test utils::tests::a_unique_id_with_path_separators_cannot_escape_the_staging_dir ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 5 tests', 'test decimal_scaler_modes_tolerant_threshold_and_bounds ... ok', 'test decimal_wrappers_w1_w2_w3_w4_and_f64_edge_cases ... ok', 'test target_sha256_and_state_guard_exact_boundaries ... ok', 'test hyperliquidity_seed_validation_order_and_hype_exemption ... ok', 'test hyperliquidity_tick_ladder_cost_and_band_boundaries ... ok', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test named_agent_cap_only_exempts_the_three_inline_nonce_keys ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 2 tests', 'test integration_constants_helpers_and_agent_wire_roundtrip ... ok', 'test replay_all_node115_agent_tracker_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 3 tests', 'test integration_with_agent_erase_and_hex_address ... ok', 'test from_ymd_hms_nano_boundary_years_and_validation ... ok', 'test replay_all_node115_emulated_vectors ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'running 2 tests', 'test both_overflow_stages_skip_force_but_even_a_miss_initializes ... ok', 'test only_present_caps_force_before_the_name_exception ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 8 tests', 'test emulated_chain_ext_matches_node115 ... ok', 'test emulated_funding_cost_matches_node115 ... ok', 'test emulated_market_cap_band_matches_node115 ... ok', 'test emulated_decimal_scaler_matches_node115 ... ok', 'test emulated_nonce_expanded_matches_node115 ... ok', 'test emulated_simulate_panic_gate_matches_node115 ... ok', 'test emulated_price_tick_matches_node115 ... ok', 'test emulated_nonce_set_check_matches_node115 ... ok', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test access_and_simulation_match_both_reserve_layouts ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 3 tests', 'test explicit_amount_and_no_change_do_not_retry ... ok', 'test terminal_fault_during_a_retry_stops_before_the_third_lookup ... ok', 'test quantities_calls_and_last_result_match_node_115 ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 7 tests', 'test gate_record_comparison_rejects_an_inverted_or_shifted_gate ... ok', 'test gated_static_0x64fdbb0_is_sorted_and_extends_the_mainnet_set ... ok', 'test gated_tag3_selector_fires_only_for_mainnet ... ok', 'test gated_selector_matches_the_binary_derived_gate_records ... ok', 'test wrapper_selector_0x46f40b0_differs_from_0x46f3fc0_only_for_mainnet ... ok', 'test packet_comparison_rejects_a_one_byte_change ... ok', 'test rust_sets_equal_the_binary_derived_packet_contents ... ok', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test clock_to_unix_millis_handles_extreme_years_without_overflow_or_wrap ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 10 tests', 'test agent_erase_state_reexport_works_cleanly ... ok', 'test chain_ext_dispatches_all_4_chains_and_sorted_privileged_sets ... ok', 'test decimal_scaler_modes_and_wrappers_match_node115_rules ... ok', 'test f64_to_decimal_matches_0x5c43c60_and_0x43099f0 ... ok', 'test f64_to_decimal_clamp_checks_zero_quotient_before_rounding ... ok', 'test hyperliquidity_tick_ladder_cost_and_seed_validation ... ok', 'test nonce_set_deserialization_and_state_guards_enforce_node115_invariants ... ok', 'test nonce_ring_enforces_precedence_bounds_pending_eviction_and_19_expanded_addresses ... ok', 'test utils_sha256_keccak256_and_hard_link_and_replace_match_node115 ... ok', 'test nonce_set_validates_past_the_initial_messagepack_reserve ... ok', 'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'running 3 tests', 'test expanded_window_table_equals_the_target_constants ... ok', 'test check_vectors_match_target_0x4228080 ... ok', 'test persistent_sequences_match_target_0x4228310 ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'running 2 tests', 'test repeated_key_keeps_first_position ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 2 tests', 'test bucket_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 2 tests', 'test scale_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.12s', 'running 1 test', 'test passes_match_the_target ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s', 'running 1 test', 'test trades_match_the_target ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 2 tests', 'test account_values_match_the_target ... ok', 'test withdrawals_match_the_target ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(ENTRY) == (ENTRY, 0x2BB68D6), "retry extent")
    ceiling = struct.unpack_from("<d", image.blob, image.offset(0x4590B8))[0]
    pc = 0x2BB54F5
    disp = struct.unpack_from("<i", image.blob, image.offset(pc)+4)[0]
    require(pc + 8 + disp == 0x4590B8 and ceiling == 1.01, "factor ceiling")
    result = vectors(image)
    path = HERE / "vectors.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored vectors")
    print("node #115", SHA)
    print("0x2bb52a0..0x2bb68d6", len(result.splitlines())-1, "vectors, factor ceiling", ceiling)
    for va, old, new in [(0x2BB59F5, 3, 2), (0x2BB59E4, 0xfb, 0xfa),
                         (0x2BB5365, 0x3f, 0x3e), (0x2BB5383, 0x3f, 0x3e)]:
        require(image.blob[image.offset(va)] == old, "patch site")
        changed = vectors(image, {va: new})
        count = sum(a != b for a, b in zip(result.splitlines(), changed.splitlines(), strict=True))
        require(count, "undetected corruption")
        print(hex(va), "changed", count, "vectors")


if __name__ == "__main__":
    main()
