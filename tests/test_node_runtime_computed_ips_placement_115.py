"""RE-012 #3927. Exercise the #115 peer IP builder and its failure edges offline."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-computed-ips-placement"
V = runpy.run_path(str(P / "verify.py"))
X, ENTRY, MODEL = V["X"], V["ENTRY"], V["MODEL"]


class ComputedIpsPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((P / "records.json").read_bytes())
        cls.target = V["check_image"](V["U"].load_target())
        cls.final = cls.packet["compiler_result"]
        model = bytearray.fromhex(cls.final["compiler"]["body"])
        for pos, _, dest in cls.final["model_fields"]:
            struct.pack_into("<i", model, pos, dest - MODEL - pos - 4)
        cls.model = bytes(model)

    def test_whole_builder_and_negative(self):
        self.assertEqual(self.packet["target_sha256"], X.SHA256)
        for path, digest in self.packet["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), digest)
        plain = self.packet["plain"]
        self.assertEqual(len(bytes.fromhex(plain["compiler"]["body"])), 1803)
        self.assertEqual(plain["replay"]["cases"], 204)
        self.assertNotEqual(*plain["frames"])
        code, row = V["bind"](self.final, self.target)
        self.assertEqual([row], self.packet["records"])
        self.assertEqual((len(code), row["fixed_equal"], len(row["raw_differences"])), (1760, 1672, 80))
        self.assertEqual(code, self.target)
        self.assertEqual(code, (P / "placed.bin").read_bytes())
        self.assertEqual(V["window"](row), json.loads(V["SHARD"].read_bytes()))
        self.assertEqual(V["decode"](MODEL, self.model)[0], self.final["model_fields"])

    def test_relocation_and_unwind_controls(self):
        for i in range(22):
            bad = copy.deepcopy(self.final)
            bad["compiler"]["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "compiler displacement"):
                V["bind"](bad, self.target)
        bad = copy.deepcopy(self.final)
        bad["model_fields"][2][2] += 1
        with self.assertRaisesRegex(ValueError, "ordered destinations"):
            V["bind"](bad, self.target)
        for key in ("cfa", "lsda"):
            bad = copy.deepcopy(self.final)
            frame = bad["frames"][1]
            frame[key] = frame[key][:-2] + "01"
            with self.assertRaisesRegex(ValueError, "unwind"):
                V["bind"](bad, self.target)
        with self.assertRaisesRegex(ValueError, "unexpected view IR"):
            V["C"]["lower"]("")

    def test_both_builder_mutations_at_separate_address(self):
        controls = json.loads((V["PRIOR"] / "records.json").read_bytes())["controls"]
        for addr in (0x5b2abf9, 0x5b2ad44):
            old, new, q, before, after = controls[hex(addr)]
            self.assertNotEqual(before, after)
            self.assertEqual(self.model[addr-ENTRY], old)
            V["replay"](self.model, [(q, before)])
            mutated = bytearray(self.model)
            mutated[addr-ENTRY] = new
            V["replay"](mutated, [(q, after)])

    def test_drop_ownership_and_double_faults(self):
        for code, start, frame in zip((self.target, self.model), (ENTRY, MODEL), self.final["frames"]):
            result = V["cleanup"](code, start, frame["sites"])
            self.assertEqual(result, self.packet["cleanup"])
            self.assertEqual(sum(t[-1] == "resume" for t in result["traces"]), 9)
            self.assertEqual(sum(t[-1] == "abort" for t in result["traces"]), 21)
            sites = copy.deepcopy(frame["sites"])
            sites[1][2] = 0
            with self.assertRaisesRegex(ValueError, "landing pad"):
                V["cleanup"](code, start, sites)

    def test_additional_branch_inputs(self):
        # The prior end-to-end fixtures use history rings and initialized
        # main signers. Check the complementary paths at their live inputs.
        for code, start in ((self.target, ENTRY), (self.model, MODEL)):
            m = X.Machine(None)
            sp, stake, root = X.STACK_TOP-0x300, X.HEAP_BASE, X.HEAP_BASE+0x1000
            m.regs[X.RSP], m.regs[X.R14], m.regs[X.R13] = sp, stake, 1 << 63
            seen = set()

            def read(pc, n):
                self.assertTrue(start <= pc < start+len(code))
                return bytearray(code[pc-start:pc-start+n])

            def step(pc, end):
                for _ in range(80):
                    if pc == end:
                        return
                    seen.add(pc)
                    pc = m.step(X.decode(read, start+pc))-start
                self.fail("expected join was not reached")

            for pointer, length in ((root, 7), (0, 0)):
                m.memory.put_bytes(stake+0x48, struct.pack("<4Q", 1 << 63, pointer, 2, 7))
                step(0xbf, 0x19c)
                words = struct.unpack("<10Q", m.memory.bytes_at(sp+0x10, 80))
                tag = int(bool(pointer))
                self.assertEqual(words, (tag, 0, pointer, 2, tag, 0, pointer, 2, length, 2))

            m.regs[X.RAX] = root
            step(0x1b6, 0x203)
            self.assertEqual(m.memory.bytes_at(sp+0x10, 72), bytes(72))
            m.memory.write(sp+0xf, 1, 1)
            m.memory.write(stake+0xd0, 8, 1 << 63)
            step(0x234, 0x34e)
            self.assertEqual(m.memory.read(sp+0xf, 1), 0)
            step(0x5c1, 0x61e)
            for offset in (0x10, 0x30, 0x50):
                self.assertEqual(m.memory.read(sp+offset, 8), 0)

            m.regs[X.R13], m.regs[X.RBX] = 1, 2
            m.memory.write(sp+0xd8, 8, root)
            m.memory.write(root+0xe8+16, 8, root+0x400)
            step(0x2e8, 0x269)
            self.assertEqual((m.regs[X.RAX], m.regs[X.R13]), (root+0x400, 0))

            # A nonempty additional set with a null root goes to unwrap_failed.
            m.memory.write(stake+0x300, 8, 1)
            step(0x523, 0x666)
            self.assertEqual(m.regs[X.RDI], V["LOCATION"])
            call = X.decode(read, start+0x666)
            self.assertEqual((call.op, m.address(call.a)), ("calli", V["SLOTS"]["unwrap_failed"][0]))
            self.assertEqual(set(self.packet["missing"])-seen, {0x2d8, 0x666, 0x66c})
