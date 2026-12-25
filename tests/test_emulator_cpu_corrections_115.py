"""Forms that emulators got wrong when compared with a real CPU: bt* [mem], reg, rotate flags and sqrt of -0.0, NaN in divisions."""
import importlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
BASE = 0x5000
BITS = {0xA3: lambda b, m: b, 0xAB: lambda b, m: b | m, 0xB3: lambda b, m: b & ~m, 0xBB: lambda b, m: b ^ m}
MEMORY = """evm_blake2f_compress115 evm_keccak_ripemd_115 fees_credit_caller_115 hl_quantities_deploy_dispatch_115
hl_quantities_ring_map_115 hl_storage_owned_home_path_115 oi_cap_predicate_115 oi_price_gate_115 prune_user_states_115
re8_quorum_count115 risk_position_update115 staking_admission_gate115 staking_listed_set115 staking_validator_nested_key115
staking_validator_reference115 staking_validator_snapshot115 transport_registry_map_115 vault_amount_helper115
vault_base_conversion115 vault_withdraw_gate_115""".split()
SQRT = """hl_storage_owned_home_path_115 mid_market_order_builder_115 node115_consensus_timeout_flow oi_cap_predicate_115
oi_price_gate_115 re19_json_number_tail_115 re8_quorum_count115 ripemd160_precompile_115 risk_position_family115
risk_position_ratio115 risk_position_update115 staking_admission_gate115 staking_listed_set115 staking_membership_request115
staking_snapshot_members115 staking_validator_nested_key115 staking_validator_reference115 staking_validator_snapshot115
transport_hpack_decode_115 transport_hpack_encode_115""".split()


class Bytes:
    """Flat memory; the emulators use both write(addr, count, value) and write(addr, value, size)."""
    def __init__(self, last):
        self.data, self.last = bytearray(64), last

    def read(self, addr, count):
        return int.from_bytes(self.data[addr - BASE:addr - BASE + count], "little")

    def write(self, addr, x, y=8):
        count, value = (y, x) if self.last else (x, y)
        self.data[addr - BASE:addr - BASE + count] = value.to_bytes(count, "little")


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.regs, m.xmm, m.intercepts = [0] * 16, [0] * 16, {}
    m.cf = m.zf = m.sf = m.of = m.pf = False
    code = mod.Memory.write.__code__
    m.memory = Bytes(code.co_varnames[3] == "size")
    return m


def step(mod, m, raw):
    data = bytes(raw) + bytes(16)
    row = mod.decode(lambda va, n: data[va - 0x1000:va - 0x1000 + n], 0x1000)
    assert row.next == 0x1000 + len(raw)
    m.step(row)


class CpuCorrections(unittest.TestCase):
    def test_register_index_into_memory_is_a_signed_bit_offset(self):
        tried = 0
        for name in MEMORY:
            mod = importlib.import_module(name)
            for op, change in BITS.items():
                raw = [0x0F, op, 0x16]  # bt* [rsi], edx
                try:
                    mod.decode(lambda va, n: (bytes(raw) + bytes(16))[va - 0x1000:va - 0x1000 + n], 0x1000)
                except mod.EvidenceError:
                    continue
                for index in (-65, -1, 5, 32, 77):
                    for fill in (0x00, 0xFF):
                        with self.subTest(tool=name, op=hex(op), index=index, fill=fill):
                            m = machine(mod)
                            m.memory.data[:] = bytes([fill]) * 64
                            m.regs[6], m.regs[2] = BASE + 32, index & 0xFFFFFFFF
                            want = bytearray(m.memory.data)
                            at, mask = 32 + (index >> 3), 1 << (index & 7)
                            want[at] = change(want[at], mask) & 0xFF
                            step(mod, m, raw)
                            self.assertEqual((m.cf, m.memory.data), (fill == 0xFF, want))
                            tried += 1
        self.assertGreaterEqual(tried, 10 * len(MEMORY))

    def test_rotates_set_cf_and_of(self):
        for name in ("evm_blake2f_compress115", "vault_amount_helper115"):
            mod = importlib.import_module(name)
            for raw, value, result, cf, of in (
                    ((0xD1, 0xC3), 0x80000000, 1, True, True),               # rol ebx, 1
                    ((0xD1, 0xCB), 1, 0x80000000, True, True),               # ror ebx, 1
                    ((0xC1, 0xC3, 8), 0x01000000, 1, True, None),            # rol ebx, 8
                    ((0xC1, 0xCB, 8), 0x80, 0x80000000, True, None),         # ror ebx, 8
                    ((0xC1, 0xCB, 32), 0x80000001, 0x80000001, False, False)):  # a count of 0 keeps the flags
                with self.subTest(tool=name, raw=bytes(raw).hex()):
                    m = machine(mod)
                    m.regs[3] = value
                    step(mod, m, raw)
                    self.assertEqual((m.regs[3], m.cf), (result, cf))
                    if of is not None:
                        self.assertEqual(m.of, of)

    def test_sqrt_keeps_negative_zero_and_rounds_correctly(self):
        for name in SQRT:
            mod = importlib.import_module(name)
            for prefix, source, want in ((0xF2, 1 << 63, 1 << 63), (0xF3, 1 << 31, 1 << 31),
                                         (0xF2, 0x3690000000000001, 0x3B40000000000000)):
                with self.subTest(tool=name, prefix=hex(prefix), source=hex(source)):
                    m = machine(mod)
                    m.xmm[1] = source
                    step(mod, m, (prefix, 0x0F, 0x51, 0xC1))
                    self.assertEqual(m.xmm[0], want)

    def test_divsd_keeps_a_nan_and_returns_the_negative_default_nan(self):
        tried = 0
        for name in SQRT:
            mod = importlib.import_module(name)
            try:
                step(mod, machine(mod), (0xF2, 0x0F, 0x5E, 0xC1))
            except mod.EvidenceError:
                continue  # this tool does not model divsd
            tried += 1
            for left, right, want in ((0, 1 << 63, 0xFFF8000000000000), (0xFFF8000000000001, 0, 0xFFF8000000000001),
                                      (0x7FF8000000000005, 1 << 63, 0x7FF8000000000005),
                                      (0x3FF0000000000000, 1 << 63, 0xFFF0000000000000)):
                with self.subTest(tool=name, left=hex(left), right=hex(right)):
                    m = machine(mod)
                    m.xmm[0], m.xmm[1] = left, right
                    step(mod, m, (0xF2, 0x0F, 0x5E, 0xC1))
                    self.assertEqual(m.xmm[0], want)
        self.assertGreaterEqual(tried, 5)

    def test_movq_copies_the_low_half_between_vector_registers(self):
        for name in MEMORY:
            mod = importlib.import_module(name)
            with self.subTest(tool=name):
                m = machine(mod)
                m.xmm[0], m.xmm[1] = (1 << 128) - 1, 7 << 64 | 0x1122334455667788
                step(mod, m, (0xF3, 0x0F, 0x7E, 0xC1))
                self.assertEqual(m.xmm[0], 0x1122334455667788)

    def test_cvttsd2si_without_rex_w_has_a_32_bit_result(self):
        for name in ("bole_index_writer_115", "node115_consensus_timeout_flow", "oi_cap_predicate_115", "oi_price_gate_115", "prune_user_states_115"):
            mod = importlib.import_module(name)
            for source, narrow, wide in ((0xBFF8000000000000, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF),  # -1.5
                                         (0x41F0000000000000, 0x80000000, 0x100000000)):  # 2**32
                for raw, want in (((0xF2, 0x0F, 0x2C, 0xC1), narrow), ((0xF2, 0x48, 0x0F, 0x2C, 0xC1), wide)):
                    with self.subTest(tool=name, source=hex(source), raw=bytes(raw).hex()):
                        m = machine(mod)
                        m.xmm[1] = source
                        step(mod, m, raw)
                        self.assertEqual(m.regs[0], want)


if __name__ == "__main__":
    unittest.main()
