import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bridge_eth_event_wire_115 as wire  # noqa: E402

PACKET = ROOT / 'research/work-items/bridge-eth-event-wire-115'
IMAGE = wire.load_image()
USER = bytes(range(0x40, 0x54))
DIGEST = bytes(range(0xA0, 0xC0))


def flat_bytes(named, usd, block, t, i, event_name):
    """Independent hand-built msgpack of the flat action for the default fixture, no use of the rule list."""
    def uint(value):
        return bytes([value]) if value < 0x80 else bytes([0xCC, value]) if value < 0x100 else b'\xcd' + value.to_bytes(2, 'big')

    def text(value):
        raw = value.encode()
        return (bytes([0xA0 | len(raw)]) if len(raw) < 32 else bytes([0xD9, len(raw)])) + raw
    key = (lambda name: text(name)) if named else (lambda name: b'')
    ident = bytes([0x85 if named else 0x95]) + key('b') + uint(block) + key('t') + uint(t) + key('e') + text(event_name) + key('i') + uint(i) + key('h') + text('0x' + DIGEST.hex())
    head = bytes([0x84 if named else 0x94])
    return head + key('type') + text('VoteEthDepositAction') + key('user') + text('0x' + USER.hex()) + key('usd') + uint(usd) + key('ethId') + ident


class BridgeEthEventWire115(unittest.TestCase):
    def test_binary_identity(self):
        self.assertEqual(hashlib.sha256(IMAGE.blob).hexdigest(), wire.SHA256)
        self.assertEqual(wire.SHA256, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        with self.assertRaises(wire.EvidenceError):
            wire.load_image(wire.BINARY, '0' * 64)

    def test_entries_are_unwind_starts(self):
        for target in wire.TARGETS:
            self.assertEqual(IMAGE.exact_fde(target)[0], target)
        for copy, base in wire.SERIALIZER_COPIES + wire.DECODER_COPIES:
            self.assertEqual(IMAGE.exact_fde(copy)[0], copy)
            self.assertIn(base, wire.NAMES)
        with self.assertRaises(wire.EvidenceError):
            IMAGE.exact_fde(wire.TARGETS[0] + 1)
        with self.assertRaises(wire.EvidenceError):
            IMAGE.offset(0x10)

    def test_import_slots_come_from_the_dynamic_symbols(self):
        roles = IMAGE.symbol_slots()
        self.assertEqual(sorted(set(roles.values())), ['alloc', 'compare', 'copy', 'free', 'realloc', 'stop'])
        self.assertEqual(roles[0x64DF508], 'copy')
        self.assertEqual(roles[0x64E1570], 'alloc')
        relative = IMAGE.relative()
        for slot, entry in ((0x64DF480, 0x6355830), (0x64DF4A0, 0x635DE30)):
            self.assertEqual(relative[slot], entry)
            self.assertIn(entry, wire.ALLOCATOR_ENTRIES)

    def test_flat_message_bytes_against_a_hand_built_form(self):
        harness = wire.Harness(IMAGE)
        for entry in (wire.FLAT_MP_A, wire.FLAT_MP_B):
            for named in (1, 0):
                for event, name in enumerate(wire.EVENTS):
                    case = wire.Ser('flat', entry, wire.Action(usd=100, block=0x1234, t=9, i=300, event=event), named)
                    self.assertEqual(harness.serialize(case), flat_bytes(named, 100, 0x1234, 9, 300, name))

    def test_every_entry_and_copy_matches_the_rule_list(self):
        harness = wire.Harness(IMAGE)
        for entry in sorted(wire.FORMS):
            for named in (1, 0) if wire.FORMS[entry][0] != 'j' else (1,):
                case = wire.Ser('all', entry, wire.Action(usd=0x10000, block=wire.MASK[8], event=5), named, 0)
                self.assertEqual(wire.run_case(harness, case), wire.spec_ser(case))
        copies = wire.copy_rows(IMAGE, harness, wire.named_cases())
        self.assertEqual(len(copies), 13)
        self.assertTrue(all(row[4] > 0 for row in copies))

    def test_reader_rules(self):
        harness = wire.Harness(IMAGE)
        rows = {name: value for name, value in wire.action_cases()}
        for entry in wire.DECODERS:
            for name in ('good', 'seq_good', 'extra_key', 'dup_usd', 'usd_minus', 'usd_newtype', 'user_upper', 'user_short', 'id_seq', 'not_struct_unit'):
                case = wire.De(name, entry, rows[name])
                self.assertEqual(wire.run_case(harness, case), wire.spec_run(case), name)
        good = wire.run_case(harness, wire.De('good', wire.DE_ACT_R, rows['good']))
        self.assertEqual(good[0], 'ok')
        self.assertEqual(good[1], 100000000)
        refused = wire.run_case(harness, wire.De('extra', wire.DE_ACT_R, rows['extra_key']))
        self.assertEqual(refused[0], 'error')
        self.assertIn('unknown field', refused[1])
        unit_json = wire.run_case(harness, wire.De('unit', wire.DE_ACT_J, rows['not_struct_unit']))
        unit_rmp = wire.run_case(harness, wire.De('unit', wire.DE_ACT_R, rows['not_struct_unit']))
        self.assertIn('null', unit_json[1])
        self.assertIn('unit value', unit_rmp[1])

    def test_event_names_and_texts_come_from_the_file(self):
        rows = wire.event_rows(IMAGE)
        self.assertEqual(len(rows), 18)
        self.assertEqual([row[1] for row in rows[:6]], list(wire.EVENTS))
        self.assertEqual(len(wire.text_rows(IMAGE)), 5)

    def test_negative_controls_are_all_caught(self):
        harness = wire.Harness(IMAGE)
        cases = wire.named_cases()
        named = wire.check_all(harness, cases)
        table = {}
        for target in wire.TARGETS:
            low, high = IMAGE.exact_fde(target)
            table[target] = [wire.row_at(IMAGE, va) for va in sorted(harness.machine.seen) if low <= va < high]
            for row in table[target]:
                row.data = bytes(IMAGE.blob[IMAGE.offset(row.va):IMAGE.offset(row.va) + row.size])
        rows = wire.negative_controls(IMAGE, harness, named, table)
        self.assertGreaterEqual(len(rows), 30)
        self.assertEqual([row for row in rows if not row[3]], [])

    def test_a_wrong_rule_list_is_rejected(self):
        harness = wire.Harness(IMAGE)
        case = wire.Ser('x', wire.FLAT_MP_A, wire.Action(usd=0x7F), 1)
        want = wire.spec_ser(case)
        self.assertEqual(wire.run_case(harness, case), want)
        right = wire.mp_uint
        restore = wire.patched('mp_uint', lambda value: b'\xcc' + bytes([value]) if value == 0x7F else right(value))
        try:
            self.assertNotEqual(wire.run_case(harness, case), wire.spec_ser(case))
        finally:
            restore()

    def test_a_flipped_head_byte_is_detected(self):
        probe = wire.Harness(IMAGE)
        case = wire.Ser('x', wire.NEST_MP_A, wire.Action(), 1)
        wire.run_case(probe, case)
        low, high = IMAGE.exact_fde(wire.NEST_MP_A)
        rows = [wire.row_at(IMAGE, va) for va in sorted(probe.machine.seen) if low <= va < high]
        for row in rows:
            row.data = bytes(IMAGE.blob[IMAGE.offset(row.va):IMAGE.offset(row.va) + row.size])
        head = wire.bound_imm_rows(wire.NEST_MP_A, rows)[0]
        self.assertEqual(head.data[head.imm_at], 0x82)
        broken = wire.Harness(IMAGE, {head.va + head.imm_at: 0x83})
        self.assertNotEqual(wire.run_case(broken, case), wire.spec_ser(case))

    def test_corrupted_inputs_are_refused(self):
        damaged = bytearray(IMAGE.blob)
        damaged[IMAGE.offset(IMAGE.relative()[wire.EVENT_POOLS[1]])] ^= 0x20
        with self.assertRaises(wire.EvidenceError):
            wire.event_rows(wire.Image(bytes(damaged)))
        cut = wire.Image(bytes(IMAGE.blob))
        cut.named = dict(cut.named)
        cut.named['.rela.dyn'] = dict(cut.named['.rela.dyn'], size=cut.named['.rela.dyn']['size'] + 1)
        with self.assertRaises(wire.EvidenceError):
            list(cut.relocations())

    def test_committed_packet_is_consistent(self):
        manifest = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 12)
        for line in manifest:
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        measure = json.loads((PACKET / 'measure.json').read_text())
        evidence = json.loads((PACKET / 'evidence.json').read_text())
        self.assertEqual(measure['cases'], evidence['cases'])
        self.assertGreaterEqual(measure['cases'], 10000)
        self.assertGreaterEqual(measure['negative_controls'], 30)
        self.assertEqual(measure['negative_detected'], measure['negative_controls'])
        self.assertEqual(evidence['sha256'], wire.SHA256)


# ---- exact-record tests (appended) ----

class ExactRecordTests(unittest.TestCase):
    def test_action_and_serializer_records_exact(self):
        for kw in ({"event": True}, {"event": -1}, {"event": 6}, {"event": 1.0}, {"usd": True},
                   {"usd": -1}, {"usd": wire.MASK[8] + 1}, {"usd": 1.5}, {"block": "5"},
                   {"digest": bytearray(range(0xA0, 0xC0))}, {"digest": list(range(32))},
                   {"digest": bytes(31)}, {"user": bytes(19)}, {"digest": "ab" * 32}):
            with self.assertRaises(wire.EvidenceError):
                wire.Action(**kw)
        action = wire.Action()
        action.event = True
        with self.assertRaises(wire.EvidenceError):
            wire.spec_ser(wire.Ser("x", wire.FLAT_MP_A, action, 1))
        for named in ("x", 2, True, 1.0):
            with self.assertRaises(wire.EvidenceError):
                wire.Ser("x", wire.FLAT_MP_A, wire.Action(), named)
        for entry in (1.0, 0x1234, "x"):
            with self.assertRaises(wire.EvidenceError):
                wire.Ser("x", entry, wire.Action(), 1)
        with self.assertRaises(wire.EvidenceError):
            wire.De("x", 0x1234, wire.GOOD_ACT)
        for value in (True, 1.5, -1, wire.MASK[8] + 1, "5"):
            with self.assertRaises(wire.EvidenceError):
                wire.mp_uint(value)
        with self.assertRaises(wire.EvidenceError):
            wire.mp_str(b"ab")
        with self.assertRaises(wire.EvidenceError):
            wire.mp_pack(True, 1)
        with self.assertRaises(wire.EvidenceError):
            wire.mp_pack([["b", 1]], 1)
        with self.assertRaises(wire.EvidenceError):
            wire.mp_pack({"b": 1}, 1)
        with self.assertRaises(wire.EvidenceError):
            wire.mp_pack([("b", 1)], "x")
        with self.assertRaises(wire.EvidenceError):
            wire.json_pack(True)
        with self.assertRaises(wire.EvidenceError):
            wire.json_pack([["b", 1]])
        # exact-record controls: pinned encodings unchanged
        self.assertEqual(wire.mp_uint(0), b"\x00")
        self.assertEqual(wire.mp_uint(0x7F), b"\x7f")
        self.assertEqual(wire.mp_uint(0x80), b"\xcc\x80")
        self.assertEqual(wire.mp_uint(wire.MASK[8]), b"\xcf" + wire.MASK[8].to_bytes(8, "big"))
        self.assertEqual(wire.mp_pack([("b", 1)], 1), bytes.fromhex("81a16201"))
        self.assertEqual(wire.mp_pack([("b", 1)], 0), bytes.fromhex("9101"))
        self.assertEqual(wire.json_pack([("b", 1)]), '{\n  "b": 1\n}')
        flat = wire.spec_ser(wire.Ser("c", wire.FLAT_MP_A, wire.Action(), 1))
        self.assertTrue(flat[1].startswith("84a474797065"))
        compact = wire.spec_ser(wire.Ser("c", wire.FLAT_MP_A, wire.Action(), 0))
        self.assertTrue(compact[1].startswith("94"))

    def test_content_records_exact(self):
        for value in (-1, wire.MASK[8] + 1, 1.5, (1, 2), bytearray(b"x")):
            with self.assertRaises(wire.EvidenceError):
                wire.wrap(value)

        class S(str):
            pass

        class L(list):
            pass

        with self.assertRaises(wire.EvidenceError):
            wire.wrap(S("x"))
        with self.assertRaises(wire.EvidenceError):
            wire.wrap(L([1]))
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaises(wire.EvidenceError):
            wire.wrap(cyclic)
        for kind, value in ((True, 5), (1.0, 5), ("x", 5), (wire.U8, True), (wire.U8, 1.5),
                            (wire.U8, "x"), (wire.U8, 256), (wire.U64, -1), (wire.I8, 256),
                            (wire.BOOL, "yes"), (wire.STRING, b"ab"), (wire.BYTES, list(range(32))),
                            (wire.BYTES, bytearray(range(32))), (wire.SEQ, (wire.Con(wire.U64, 1),)),
                            (wire.MAP, {"ab": 1}), (wire.MAP, [[wire.Con(wire.STRING, "a"), wire.Con(wire.U64, 7)]])):
            with self.assertRaises(wire.EvidenceError):
                wire.Con(kind, value)
        mutated = wire.Con(wire.U8, 7)
        mutated.value = 256
        with self.assertRaises(wire.EvidenceError):
            wire.spec_u64(mutated, "r")
        with self.assertRaises(wire.EvidenceError):
            wire.spec_variant(wire.Con(wire.BYTES, b"\xff"), "r")
        with self.assertRaises(wire.EvidenceError):
            wire.field_index(wire.Con(wire.BYTES, b"\xff"), ("b",), True, "r")
        with self.assertRaises(wire.EvidenceError):
            wire.spec_hex(wire.Con(wire.BYTES, bytes(32)), "x", "r")
        with self.assertRaises(wire.EvidenceError):
            wire.spec_struct(wire.Con(wire.MAP, [(wire.Con(wire.STRING, "z"), wire.Con(wire.U64, 1))]),
                             "S", ("a",), (wire.spec_u64,), "x", "r")
        # exact-record controls: pinned reader outcomes and Bad texts unchanged
        good = wire.spec_run(wire.De("c", wire.DE_ACT_R, wire.GOOD_ACT))
        self.assertEqual(good[0], "ok")
        self.assertEqual(good[1], 100000000)
        self.assertEqual(good[3], 0x7F)
        self.assertEqual(good[4], 2)
        extra = wire.spec_run(wire.De("c", wire.DE_ACT_R, wire.changed(wire.GOOD_ACT, z=1)))
        self.assertEqual(extra[0], "error")
        self.assertIn("unknown field", extra[1])
        minus = wire.spec_run(wire.De("c", wire.DE_ACT_R, wire.changed(wire.GOOD_ACT, usd=wire.number(wire.I64, wire.MASK[8]))))
        self.assertEqual(minus, ("error", "invalid value: integer `-1`, expected u64"))
        newtype = wire.spec_run(wire.De("c", wire.DE_ACT_R, wire.changed(wire.GOOD_ACT, usd=wire.Con(wire.NEWTYPE, wire.number(wire.U64, 9)))))
        self.assertEqual(newtype[0], "ok")
        self.assertEqual(newtype[1], 9)
        upper = wire.spec_run(wire.De("c", wire.DE_ACT_J, wire.changed(wire.GOOD_ACT, ethId=wire.changed(wire.GOOD_ID, h="0x" + wire.HASH.upper()))))
        self.assertEqual(upper[0], "ok")
        self.assertEqual(upper[6], wire.HASH)
        self.assertEqual(wire.spec_u64(wire.Con(wire.U8, 200), "r"), 200)
        self.assertEqual(wire.spec_u64(wire.Con(wire.I8, 5), "r"), 5)

    def test_interpreter_records_exact(self):
        mem = wire.Memory(IMAGE)
        for count, value in ((1, -1), (1, 256), (1, True), (1, 1.5), (3, 0x010203), (0, 5), (True, 7)):
            with self.assertRaises(wire.EvidenceError):
                mem.write(wire.HEAP_BASE + 0x100, count, value)
        with self.assertRaises(wire.EvidenceError):
            mem.write(float(wire.HEAP_BASE + 0x100), 1, 5)
        with self.assertRaises(wire.EvidenceError):
            mem.read(wire.HEAP_BASE + 0x100, -1)
        with self.assertRaises(wire.EvidenceError):
            mem.put_bytes(wire.HEAP_BASE + 0x100, [1, 2, 3])
        with self.assertRaises(wire.EvidenceError):
            mem.put_bytes(wire.HEAP_BASE + 0x100, "ab")
        with self.assertRaises(wire.EvidenceError):
            mem.reset(-1)
        with self.assertRaises(wire.EvidenceError):
            mem.reset(1.5)
        mem.write(wire.HEAP_BASE + 0x100, 2, 0x1234)
        self.assertEqual(mem.read(wire.HEAP_BASE + 0x100, 2), 0x1234)
        m = wire.Machine(IMAGE)
        with self.assertRaises(wire.EvidenceError):
            m.put(("r", True), 8, 7)
        with self.assertRaises(wire.EvidenceError):
            m.put(["r", 2], 8, 7)
        with self.assertRaises(wire.EvidenceError):
            m.put(("r", 2), 3, 7)
        with self.assertRaises(wire.EvidenceError):
            m.put(("r", 2), True, 0x1FF)
        with self.assertRaises(wire.EvidenceError):
            m.put(("r", 2), 8, 1.5)
        with self.assertRaises(wire.EvidenceError):
            m.get(("x", 1), 8)
        with self.assertRaises(wire.EvidenceError):
            m.get(("r", 16), 8)
        with self.assertRaises(wire.EvidenceError):
            m.address(("m", True, None, 3, 0, False))
        with self.assertRaises(wire.EvidenceError):
            m.address(("m", 1, None, 1, 1.5, False))
        with self.assertRaises(wire.EvidenceError):
            m.address(("m", 1, None, 1, 0, "x"))
        with self.assertRaises(wire.EvidenceError):
            m.condition(4.0)
        with self.assertRaises(wire.EvidenceError):
            m.condition(16)
        with self.assertRaises(wire.EvidenceError):
            m.condition(True)
        with self.assertRaises(wire.EvidenceError):
            m.set_logic(1.5, 8)
        with self.assertRaises(wire.EvidenceError):
            m.set_logic(0, 3)
        with self.assertRaises(wire.EvidenceError):
            m.run(0x1000, [1])
        with self.assertRaises(wire.EvidenceError):
            m.run(0x1000, {1.0: 5})
        with self.assertRaises(wire.EvidenceError):
            wire.Machine(IMAGE, {0x1000: 256})
        with self.assertRaises(wire.EvidenceError):
            wire.Machine(IMAGE, [(0x1000, 1)])
        with self.assertRaises(wire.EvidenceError):
            wire.to_float(True)
        with self.assertRaises(wire.EvidenceError):
            wire.to_float(1.5)
        with self.assertRaises(wire.EvidenceError):
            wire.to_bits(1)
        with self.assertRaises(wire.EvidenceError):
            wire.to_bits(True)
        with self.assertRaises(wire.EvidenceError):
            wire.fdiv(1, 2)
        # exact-record controls: operand-width wrap for exact integers is machine semantics
        m.put(("r", 2), 1, 0x1FF)
        self.assertEqual(m.regs[2], 0xFF)
        m.put(("r", 2), 8, -1)
        self.assertEqual(m.regs[2], wire.MASK[8])
        m.regs[1] = 10
        self.assertEqual(m.address(("m", 1, None, 1, 0, False)), 10)
        self.assertEqual(wire.to_float(wire.to_bits(1.5)), 1.5)
        self.assertEqual(wire.fdiv(1.0, 0.0), float("inf"))
        self.assertEqual(wire.fdiv(3.0, 2.0), 1.5)

    def test_decode_and_image_records_exact(self):
        with self.assertRaises(wire.EvidenceError):
            wire.Insn(0x1000, 1.5, "nop")
        with self.assertRaises(wire.EvidenceError):
            wire.Insn(0x1000, 2, "mov", imm=[0, 1])
        with self.assertRaises(wire.EvidenceError):
            wire.Insn(0x1000, 1, 5)
        with self.assertRaises(wire.EvidenceError):
            wire.Insn("x", 1, "nop")
        with self.assertRaises(wire.EvidenceError):
            wire.decode(lambda va, n: b"\x90" * 16, 4096.0)
        with self.assertRaises(wire.EvidenceError):
            wire.decode(lambda va, n: b"\x90", 0x1000)
        with self.assertRaises(wire.EvidenceError):
            wire.decode(lambda va, n: [0x90] * 16, 0x1000)
        with self.assertRaises(wire.EvidenceError):
            wire.decode(lambda va, n: b"\x66" * 16, 0x1000)
        with self.assertRaises(wire.EvidenceError):
            wire.decode(lambda va, n: "x" * 16, 0x1000)
        with self.assertRaises(wire.EvidenceError):
            wire.decode_range(IMAGE, 4096.0, 0x1001)
        with self.assertRaises(wire.EvidenceError):
            IMAGE.offset(4096.0)
        with self.assertRaises(wire.EvidenceError):
            IMAGE.fde(4096.0)
        with self.assertRaises(wire.EvidenceError):
            IMAGE.fde("x")
        with self.assertRaises(wire.EvidenceError):
            wire.Image(bytearray(IMAGE.blob))
        slot = IMAGE.mapped[0]["address"]
        with self.assertRaises(wire.EvidenceError):
            IMAGE.location(slot, {})
        cut = wire.Image(bytes(IMAGE.blob))
        cut.named = dict(cut.named)
        cut.named[".rela.dyn"] = dict(cut.named[".rela.dyn"], size=cut.named[".rela.dyn"]["size"] + 24 * 100000)
        with self.assertRaises(wire.EvidenceError):
            list(cut.relocations())
        with self.assertRaises(wire.EvidenceError):
            wire.load_image(wire.BINARY, 5)
        # exact-record controls
        self.assertEqual(wire.Insn(0x1000, 1, "nop").next, 0x1001)
        row = wire.decode(lambda va, n: b"\x90" * 16, 0x1000)
        self.assertEqual((row.op, row.size), ("nop", 1))
        self.assertEqual(IMAGE.offset(IMAGE.mapped[0]["address"]), IMAGE.mapped[0]["offset"])

    def test_model_reads_exact_and_mutants_diverge(self):
        harness = wire.Harness(IMAGE)
        with self.assertRaises(wire.EvidenceError):
            harness.put_action(wire.Action(event=2))
            harness.machine.memory.write(wire.ACTION + 0x40, 1, 256)
        mutated = wire.Action()
        mutated.event = 256
        with self.assertRaises(wire.EvidenceError):
            harness.put_action(mutated)
        mutated = wire.Action()
        mutated.hash = list(range(32))
        with self.assertRaises(wire.EvidenceError):
            harness.put_action(mutated)
        mutated = wire.Action()
        mutated.usd = -1
        with self.assertRaises(wire.EvidenceError):
            harness.put_action(mutated)
        harness.fresh()
        harness.static_top = wire.HEAP_BASE + 0x8000
        bad = wire.Con(wire.U8, 7)
        bad.value = True
        with self.assertRaises(wire.EvidenceError):
            harness.lay(wire.CONTENT, bad)
        bad = wire.Con(wire.STRING, "ab")
        bad.value = b"ab"
        with self.assertRaises(wire.EvidenceError):
            harness.lay(wire.CONTENT, bad)
        bad = wire.Con(wire.SEQ, [])
        bad.value = (wire.Con(wire.U64, 1),)
        with self.assertRaises(wire.EvidenceError):
            harness.lay(wire.CONTENT, bad)
        with self.assertRaises(wire.EvidenceError):
            harness.alloc(True)
        with self.assertRaises(wire.EvidenceError):
            harness.alloc(-16)
        with self.assertRaises(wire.EvidenceError):
            harness.alloc(1.5)
        with self.assertRaises(wire.EvidenceError):
            harness.expect("x", "t")
        with self.assertRaises(wire.EvidenceError):
            harness.vector(wire.SERIALIZER, True)
        with self.assertRaises(wire.EvidenceError):
            harness.vector(wire.SERIALIZER, -1)
        with self.assertRaises(wire.EvidenceError):
            wire.render({})
        with self.assertRaises(wire.EvidenceError):
            wire.describe_case(None, ("bogus",))
        with self.assertRaises(wire.EvidenceError):
            wire.describe_case(None, ("bytes", 1.5))
        with self.assertRaises(wire.EvidenceError):
            wire.patched("nope_xyz", lambda v: v)
        with self.assertRaises(wire.EvidenceError):
            wire.patched("mp_uint", 5)
        with self.assertRaises(wire.EvidenceError):
            wire.spread([1, 2, 3], 1.5)
        with self.assertRaises(wire.EvidenceError):
            next(wire.lcg(1.5))
        with self.assertRaises(wire.EvidenceError):
            wire.vector_cases(1.5)
        with self.assertRaises(wire.EvidenceError):
            wire.changed([], a=1)
        with self.assertRaises(wire.EvidenceError):
            wire.map_of(["b", 1])
        with self.assertRaises(wire.EvidenceError):
            wire.run_case(harness, object())
        with self.assertRaises(wire.EvidenceError):
            wire.first_failure(harness, [wire.Ser("x", wire.FLAT_MP_A, wire.Action(), 1)], [])
        # exact-record controls: fixture writes and every wrong reconstruction still diverges
        harness.fresh()
        harness.put_action(wire.Action(usd=100, event=3))
        self.assertEqual(harness.read(wire.ACTION), 100)
        self.assertEqual(harness.read(wire.ACTION + 0x40, 1), 3)
        harness.fresh()
        harness.static_top = wire.HEAP_BASE + 0x8000
        harness.lay(wire.CONTENT, wire.Con(wire.U64, 5))
        self.assertEqual(harness.read(wire.CONTENT, 1), wire.U64)
        self.assertEqual(harness.read(wire.CONTENT + 8), 5)

        def outcome(case):
            try:
                return wire.spec_run(case)
            except Exception as error:
                return (type(error).__name__, str(error))

        cases = wire.named_cases()
        base = [outcome(case) for case in cases]
        for label, name, fn in wire.spec_mutants():
            restore = wire.patched(name, fn)
            try:
                diverged = sum(1 for case, want in zip(cases, base) if outcome(case) != want)
            finally:
                restore()
            self.assertGreater(diverged, 0, label)


if __name__ == '__main__':
    unittest.main()
