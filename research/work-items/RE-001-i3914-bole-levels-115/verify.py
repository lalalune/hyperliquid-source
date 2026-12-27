"""RE-001 #3914. Trace BOLE settlement selectors and interpret the consumers on #115."""
import argparse
import itertools
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEPARATE, INLINE = 0x2BB7270, 0x55DEFD0
LOADS = (0x2BB80A8, 0x2BB81D0, 0x2BB8779, 0x2BB8801, 0x2BB8BF6, 0x2BB8E89)
STATE = cpu.HEAP_BASE
ADDRESS, USER, RESERVES, RECORD = (STATE + i * 4096 for i in range(1, 5))
SCALE = 10**14
U64 = (1 << 64) - 1


def require(condition, message):
    if not condition:
        raise cpu.EvidenceError(str(message))


class Trace(cpu.Machine):
    def through(self, pc, *ends):
        for _ in range(350):
            if pc in ends:
                return pc
            if pc not in self.cache:
                self.cache[pc] = cpu.decode(self.read_code, pc)
            row = self.cache[pc]
            if pc in (0x2BB90A1, 0x55E0386):
                # ABI of compiler-builtins __udivti3. No native calls.
                r = self.regs
                require(row.op == "calli" and self.image.relative()[self.address(row.a)] == 0x63EFEC0,
                        "u128 division slot")
                num = (r[cpu.RSI] << 64) | r[cpu.RDI]
                den = (r[cpu.RCX] << 64) | r[cpu.RDX]
                quotient = num // den
                r[cpu.RAX], r[cpu.RDX] = quotient & U64, quotient >> 64
                pc = row.next
            else:
                pc = self.step(row)
        raise cpu.Halt(f"unexpected path at {pc:#x}")

    def selector(self, inline, flag, operation):
        """Follow real calls from the two-leg parent, with a supplied user and enabled market."""
        self.memory.reset(0x5000)
        m = self.memory
        m.put_bytes(STATE, bytes(0x5000))
        m.write(STATE + 0x7BC, 1, 1)
        self.real = {0x2C62590, 0x2762570, SEPARATE, INLINE}
        r = self.regs = [cpu.POISON] * 16
        r[cpu.RSP] = cpu.STACK_TOP - 0x108
        r[cpu.RDI], r[cpu.RSI], r[cpu.RDX] = STATE, ADDRESS, 42
        r[cpu.RCX], r[cpu.R8], r[cpu.R9] = flag, USER, RESERVES
        parent, first, second = ((0x55DED30, 0x55DEDCA, 0x55DEDD9) if inline else
                                 (0x2C622F0, 0x2C6238A, 0x2C62399))
        self.through(parent, first)
        require(r[cpu.RSI] == 3, "withdraw operation")
        pc = first
        if operation == 0:
            # Branch-independent second call setup, with a zero result from the first.
            r[cpu.RAX] = 0
            pc = self.through(cpu.decode(self.read_code, first).next, second)
        require(r[cpu.RSI] == operation, "operation")
        self.through(pc, INLINE if inline else SEPARATE)
        if inline:
            self.through(INLINE, 0x55DF194)
        else:
            self.through(SEPARATE, 0x2BB7540)
        self.sp = r[cpu.RSP]
        if inline:
            return self.stack(0x47, 1), self.stack(0x1f, 1), self.stack(0x1a8)
        target, level = self.stack(0x84, 4), self.stack(0x3c, 4)
        # Use the target-check-enabled path of the first amount calculation.
        config = STATE + 0x800
        m.write(self.stack(0x18) + 0x20, 8, config)
        m.write(config + 0x20, 8, config + 0x100)
        m.write(config + 0x128, 1, 1)
        self.through(0x2BB7540, 0x2BB7583)
        require(self.stack(0x48, 4) == 1, "missing utilization target")
        return target, level, self.stack(0x40)

    def stack(self, offset, width=8):
        return self.memory.read(self.sp + offset, width)

    def collateral(self, inline, load, ltv, debt, weights):
        r = self.regs
        start = 0xa0 if inline else 0x140
        self.memory.put_bytes(self.sp + start, struct.pack("<6Q", 0, debt, 0, *weights))
        self.memory.put_bytes(RECORD, struct.pack("<2Q", int(ltv is not None), ltv or 0))
        if inline:
            self.through(0x55DFB4D, 0x55DFB80)
            r[cpu.R14] = RECORD
            self.through(0x55DFE6A, 0x55DFEF9)
            weight = self.stack(0x78) if r[cpu.R15] & 255 else None
        else:
            self.through(0x2BB7BBE, 0x2BB7CA8)
            r[cpu.R12] = RECORD
            self.through(load, 0x2BB8F38)
            weight = self.stack(0x98) if r[cpu.RBX] & 255 else None
        return weight, r[cpu.RDI]

    def accepts(self, inline, debt, weights):
        start = 0xa0 if inline else 0x140
        self.memory.put_bytes(self.sp + start, struct.pack("<6Q", 0, debt, 0, *weights))
        pcs = ((0x55DFF52, 0x55E0140, 0x55DFF93), (0x55E10BE, 0x55E0E11, 0x55E10CE)) if inline else (
            (0x2BB8F91, 0x2BB9146, 0x2BB90D5), (0x2BB951A, 0x2BB8C3E, 0x2BB9563))
        results = [self.through(begin, yes, no) == yes for begin, yes, no in pcs]
        require(results[0] == results[1], "valuation/updated account disagreement")
        return results[0]

    def updated_check(self, inline, tag):
        """Supply the first word of a successful reserve result. Skip its tail copy."""
        if inline:
            self.memory.write(self.sp + 0x320, 8, tag)
            self.through(0x55E0C37, 0x55E0C70)
            self.through(0x55E0C76, 0x55E0C7B)
            return self.through(0x55E106F, 0x55E109C, 0x55E0E11) == 0x55E109C
        self.memory.write(self.sp + 0x280, 8, tag)
        self.through(0x2BB8AC0, 0x2BB8B0D)
        self.through(0x2BB8B10, 0x2BB8B15)
        self.through(0x2BB9375, 0x2BB937A)
        return self.through(0x2BB94D8, 0x2BB94FF, 0x2BB8C3E) == 0x2BB94FF

    def within(self, inline, used):
        if inline:
            self.memory.write(self.sp + 0xa8, 8, used)
            return self.through(0x55E1052, 0x55E106F, 0x55E1064) == 0x55E106F
        # Re-read the selector at the second check. Supply a successful calculated ratio.
        self.through(0x2BB9280, 0x2BB92B1)
        self.regs[cpu.R12], self.regs[cpu.RAX] = self.stack(0x10), used
        return self.through(0x2BB94C2, 0x2BB94D8, 0x2BB93B8) == 0x2BB94D8


def cases():
    ordinary = (11, 23, 37)
    ratios = [None, 0, 1, SCALE//2-1, SCALE//2, SCALE//2+1, SCALE-1, SCALE, U64]
    for ltv in ratios:
        yield ltv, 7, ordinary
    for boundary in ordinary:
        for debt in (boundary-1, boundary, boundary+1):
            yield SCALE//3, debt, ordinary
    for weights in ((0, 0, 0), (U64, U64, U64), (U64, 0, U64), (U64, U64, 0),
                    (10*SCALE+1, 10*SCALE+2, U64)):
        for debt in (0, 1, U64):
            yield SCALE, debt, weights


def collect(image, patches=None):
    machine = Trace(image, patches)
    output = {}
    for inline, flag, op in itertools.product((False, True), (0, 1), (3, 0)):
        target, minimum, limit = machine.selector(inline, flag, op)
        offset = 0x50 if inline else 0x58
        require(machine.stack(offset) == op, "leg operation spill")
        for operation in (op, 1, 2):
            # Supply/repay are local branch controls only.
            machine.memory.write(machine.sp + offset, 8, operation)
            for tag in (0, 1):
                checked = machine.updated_check(inline, tag)
                key = ("check", operation, tag)
                require(output.setdefault(key, checked) == checked, "updated check disagreement")
        machine.memory.write(machine.sp + offset, 8, op)
        rows = []
        for i, (ltv, debt, sums) in enumerate(cases()):
            answers = {machine.collateral(inline, load, ltv, debt, sums)
                       for load in ((None,) if inline else LOADS)}
            require(len(answers) == 1, "six-way disagreement")
            weight, amount = answers.pop()
            accepted = machine.accepts(inline, debt, sums)
            utilization = limit + (i % 3) - 1
            allowed = machine.within(inline, utilization)
            rows.append((flag, ltv, debt, *sums, utilization, target, minimum, limit,
                         weight, amount, int(accepted), int(allowed)))
        output[inline, flag, op] = rows
    return output


def verify_routes(image):
    import bisect
    import capstone
    import re

    expected = {
        0x2C65980: (0x2422723, 0x2B7CCD8), 0x55E4AD0: (0x4DA47F3,),
        0x2C622F0: (0x234B0BC, 0x234B4B0, 0x296BB22, 0x2C62151, 0x2C65BB5),
        0x55DED30: (0x55E4E5B,), 0x2C62590: (0x2C6238A, 0x2C62399),
        0x2762570: (0x2C62653,), SEPARATE: (0x27626A6,), INLINE: (0x55DEDCA, 0x55DEDD9),
    }
    found = {a: [] for a in expected}
    text, data = image.text_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = {}
    for m in re.finditer(rb"[\xe8\xe9]", data):
        offset = m.start()
        if offset+5 > len(data):
            continue
        va = text + offset
        dest = va + 5 + struct.unpack_from("<i", data, offset+1)[0]
        if dest not in found:
            continue
        start = image.starts[bisect.bisect_right(image.starts, va)-1]
        end = image.fde_ends[start]
        require(start <= va < end, f"candidate outside FDE {va:#x}")
        if start not in decoded:
            decoded[start] = {p: (mn, args) for p, _, mn, args in
                              md.disasm_lite(data[start-text:end-text], start)}
        if decoded[start].get(va) == ("call", hex(dest)):
            found[dest].append(va)
        else:
            require(va not in decoded[start] and max(decoded[start]) > va, "unresolved direct branch")
    require(not (set(image.relative().values()) & expected.keys()), "relative pointer to route")
    require(all(tuple(found[a]) == sites for a, sites in expected.items()), "direct calls")
    for dest, pcs in found.items():
        print(hex(dest), "called at", *map(hex, pcs))
    ins = {address: args for fn in decoded.values() for address, args in fn.items()}
    for va in (0x234B0B7, 0x234B4AB, 0x2C62142, 0x242271E, 0x4DA47EE):
        require(ins[va] == ("mov", "ecx, 1"), "true flag")
    for va in (0x296BB10, 0x2B7CCD6):
        require(ins[va] == ("xor", "ecx, ecx"), "false flag")
    for path in ((0x2C65991, 0x2C659E2, 0x2C65A38, 0x2C65BB3),
                 (0x55E4AE1, 0x55E4C86, 0x55E4CD9, 0x55E4CEC, 0x55E4E57)):
        for flag in (0, 1):
            m = cpu.Machine(image)
            m.regs[cpu.RSP] = cpu.STACK_TOP-1024
            m.regs[cpu.RCX] = flag
            for pc in path:
                m.step(cpu.decode(m.read_code, pc))
                if pc != path[-1] and pc != 0x55E4CD9:
                    m.regs[cpu.RCX] = cpu.POISON
            require(m.regs[cpu.RCX] == flag, "flag forwarding")


EXPECTED_OFFLINE_LOG_EXACT = ['node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x2c65980 called at 0x2422723 0x2b7ccd8', '0x55e4ad0 called at 0x4da47f3', '0x2c622f0 called at 0x234b0bc 0x234b4b0 0x296bb22 0x2c62151 0x2c65bb5', '0x55ded30 called at 0x55e4e5b', '0x2c62590 called at 0x2c6238a 0x2c62399', '0x2762570 called at 0x2c62653', '0x2bb7270 called at 0x27626a6', '0x55defd0 called at 0x55dedca 0x55dedd9', 'flag 0 selectors and utilization 2 3 90000000000000 cases 33', 'flag 1 selectors and utilization 0 2 95000000000000 cases 33', 'operation\ttag\tcheck', '0\t0\t1', '0\t1\t1', '1\t0\t0', '1\t1\t0', '2\t0\t0', '2\t1\t0', '3\t0\t0', '3\t1\t1', 'rejected 0x2c625cd 0x3 -> 0x2', 'rejected 0x55df08e 0x3 -> 0x2', 'rejected 0x2bb94d3 0x82 -> 0x86', 'rejected 0x55e1062 0x76 -> 0x72', 'rejected 0x2bb955e 0x83 -> 0x87', 'rejected 0x55e1151 0x83 -> 0x87', 'rejected 0x2bb94ea 0x94 -> 0x95', 'rejected 0x55e1086 0x94 -> 0x95', 'rustc 1.95.0 (59807616e 2026-04-14)', 'running 6 tests', 'test agent_wire::tests::unit_roundtrip_and_errors ... ok', 'test decimal_scaler::tests::extreme_binary_exponents_do_not_overflow_or_spin ... ok', 'test agent_tracker::tests::unit_lifecycle_and_wire_interop ... ok', 'test system_address::tests::bounds ... ok', 'test nonce_set::admit_index_tests::admit_returns_the_index_after_trimming_the_oldest ... ok', 'test utils::tests::a_unique_id_with_path_separators_cannot_escape_the_staging_dir ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 5 tests', 'test hyperliquidity_seed_validation_order_and_hype_exemption ... ok', 'test decimal_scaler_modes_tolerant_threshold_and_bounds ... ok', 'test decimal_wrappers_w1_w2_w3_w4_and_f64_edge_cases ... ok', 'test hyperliquidity_tick_ladder_cost_and_band_boundaries ... ok', 'test target_sha256_and_state_guard_exact_boundaries ... ok', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test named_agent_cap_only_exempts_the_three_inline_nonce_keys ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 2 tests', 'test integration_constants_helpers_and_agent_wire_roundtrip ... ok', 'test replay_all_node115_agent_tracker_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 3 tests', 'test integration_with_agent_erase_and_hex_address ... ok', 'test from_ymd_hms_nano_boundary_years_and_validation ... ok', 'test replay_all_node115_emulated_vectors ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'running 2 tests', 'test both_overflow_stages_skip_force_but_even_a_miss_initializes ... ok', 'test only_present_caps_force_before_the_name_exception ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 8 tests', 'test emulated_chain_ext_matches_node115 ... ok', 'test emulated_market_cap_band_matches_node115 ... ok', 'test emulated_price_tick_matches_node115 ... ok', 'test emulated_funding_cost_matches_node115 ... ok', 'test emulated_simulate_panic_gate_matches_node115 ... ok', 'test emulated_decimal_scaler_matches_node115 ... ok', 'test emulated_nonce_expanded_matches_node115 ... ok', 'test emulated_nonce_set_check_matches_node115 ... ok', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test access_and_simulation_match_both_reserve_layouts ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 2 tests', 'test updated_reserve_controls_health_check ... ok', 'test settlement_modes_match_valuation_and_utilization_branches ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 3 tests', 'test explicit_amount_and_no_change_do_not_retry ... ok', 'test terminal_fault_during_a_retry_stops_before_the_third_lookup ... ok', 'test quantities_calls_and_last_result_match_node_115 ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 7 tests', 'test gate_record_comparison_rejects_an_inverted_or_shifted_gate ... ok', 'test gated_selector_matches_the_binary_derived_gate_records ... ok', 'test gated_tag3_selector_fires_only_for_mainnet ... ok', 'test wrapper_selector_0x46f40b0_differs_from_0x46f3fc0_only_for_mainnet ... ok', 'test gated_static_0x64fdbb0_is_sorted_and_extends_the_mainnet_set ... ok', 'test packet_comparison_rejects_a_one_byte_change ... ok', 'test rust_sets_equal_the_binary_derived_packet_contents ... ok', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test clock_to_unix_millis_handles_extreme_years_without_overflow_or_wrap ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 10 tests', 'test chain_ext_dispatches_all_4_chains_and_sorted_privileged_sets ... ok', 'test agent_erase_state_reexport_works_cleanly ... ok', 'test decimal_scaler_modes_and_wrappers_match_node115_rules ... ok', 'test f64_to_decimal_matches_0x5c43c60_and_0x43099f0 ... ok', 'test f64_to_decimal_clamp_checks_zero_quotient_before_rounding ... ok', 'test hyperliquidity_tick_ladder_cost_and_seed_validation ... ok', 'test nonce_set_deserialization_and_state_guards_enforce_node115_invariants ... ok', 'test nonce_ring_enforces_precedence_bounds_pending_eviction_and_19_expanded_addresses ... ok', 'test utils_sha256_keccak256_and_hard_link_and_replace_match_node115 ... ok', 'test nonce_set_validates_past_the_initial_messagepack_reserve ... ok', 'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'running 3 tests', 'test expanded_window_table_equals_the_target_constants ... ok', 'test check_vectors_match_target_0x4228080 ... ok', 'test persistent_sequences_match_target_0x4228310 ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'running 2 tests', 'test repeated_key_keeps_first_position ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', 'running 2 tests', 'test bucket_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'running 2 tests', 'test scale_boundaries ... ok', 'test target_vectors ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test target_vectors ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'Isolated unittest discovery: 2 files attempted; 0 failed.']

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
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    verify_routes(image)
    for a, n in ((SEPARATE, 9763), (INLINE, 9978)):
        require(image.exact_fde(a) == (a, a+n), "FDE")
    result = collect(image)
    lines = ["flag ltv debt low middle high used target minimum limit weight amount health within".replace(" ", "\t")]
    for flag in (0, 1):
        rows = result[False, flag, 3]
        for inline, op in itertools.product((False, True), (0, 3)):
            require(rows == result[inline, flag, op], "different settlement policy")
        print("flag", flag, "selectors and utilization", *rows[0][7:10], "cases", len(rows))
        for row in rows:
            lines.append("\t".join("-" if x is None else str(x) for x in row))
    output = "\n".join(lines)+"\n"
    gates = "operation\ttag\tcheck\n"
    for op, tag in itertools.product(range(4), range(2)):
        gates += f"{op}\t{tag}\t{int(result['check', op, tag])}\n"
    write = parser.parse_args().write
    for name, data in (("levels.tsv", output), ("gates.tsv", gates)):
        path = HERE / name
        if write:
            path.write_text(data)
        require(path.read_text() == data, name)
    print(gates.strip())
    for pc, old, new in ((0x2C625CD, 3, 2), (0x55DF08E, 3, 2),
                         (0x2BB94D3, 0x82, 0x86), (0x55E1062, 0x76, 0x72),
                         (0x2BB955E, 0x83, 0x87), (0x55E1151, 0x83, 0x87),
                         (0x2BB94EA, 0x94, 0x95), (0x55E1086, 0x94, 0x95)):
        require(image.blob[image.offset(pc)] == old, hex(pc))
        try:
            altered = collect(image, {pc: new})
        except cpu.EvidenceError as err:
            require(str(err) in ("valuation/updated account disagreement", "updated check disagreement"), err)
        else:
            require(altered != result, f"undetected corruption at {pc:#x}")
        print("rejected", hex(pc), hex(old), "->", hex(new))


if __name__ == "__main__":
    main()
