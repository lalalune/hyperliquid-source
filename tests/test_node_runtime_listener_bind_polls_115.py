"""RE-012 #3927. Listener polls, dispatch data, unwind and corruption controls."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-listener-bind-polls"
V = runpy.run_path(str(P / "verify.py"))


class ListenerBindPolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["uc"].load_target()
        cls.items = json.loads((P / "compiler.json").read_bytes())
        cls.item = cls.items["B"]

    def test_placements_and_resume_cases(self):
        code, data = (P / "placed.bin").read_bytes(), (P / "tables.bin").read_bytes()
        stored = json.loads((P / "records.json").read_bytes())["records"]
        self.assertEqual((len(code), len(data)), (5449, 196))
        for i, (key, (start, end, _, ports)) in enumerate(V["POLLS"].items()):
            body, dispatch, row = V["compare"](self.image, self.items[key], key)
            offset = 2727*i
            self.assertEqual(code[offset:offset+end-start], body)
            self.assertEqual(data[98*i:98*i+84], dispatch)
            self.assertEqual(stored[i], dict(row, code_offset=offset, data_offset=98*i, ports=ports))
            self.assertEqual((row["raw_equal"], row["fixed_equal"]), (2381-i, 2371-i))
            self.assertEqual([s["cases"] for s in row["switches"]], [
                [0x38, 0x387, 0x37a, 0xb7], [0xd5, 0x3a9, 0x394, 0x17e],
                [0x1af, 0x3d0, 0x3be, 0x2b4, 0x2de], [0x2d9, 0x3f4, 0x3e2, 0x2e3],
                [0x301, 0x418, 0x406, 0x306]])
            self.assertEqual(len(self.image.frame(start)["sites"]), 32-i)
            self.assertEqual(data[98*i+84:98*i+98], V["rodata"](self.image, ports, 14))

    def test_capacity_predicates(self):
        # Follow actual compare/branch sequences, stopping before allocator setup.
        import bole_rate115 as x
        machine = x.Machine(x.load_image())
        sentinel = 1 << 63
        for key, first, free, skip in (("A", 0x4f2, 0x50a, 0x519), ("B", 0x4eb, 0x4f8, 0xa76)):
            start = V["POLLS"][key][0]
            code = bytes.fromhex(self.items[key]["body"])
            for value in (0, 1, sentinel-1, sentinel, sentinel+1, 2*sentinel-1):
                for read in (lambda pc, count: code[pc:pc+count],
                             lambda pc, count: machine.read_code(start+pc, count)):
                    machine.regs[x.RBX] = x.HEAP_BASE
                    machine.memory.write(x.HEAP_BASE+0x78, 8, value)
                    pc = first
                    for _ in range(8):
                        if pc in (free, skip):
                            break
                        pc = machine.step(x.decode(read, pc))
                    expected = value not in (0, sentinel) if key == "A" else 0 < value < sentinel
                    self.assertEqual(pc, free if expected else skip, (key, value))

    def test_mutated_compiler_records(self):
        for fault in ("body", "symbol", "switch", "lsda", "literal", "addend"):
            with self.subTest(fault=fault):
                item = copy.deepcopy(self.item)
                if fault == "body":
                    data = bytearray.fromhex(item["body"])
                    data[0x73a] ^= 4  # descriptor slot
                    item["body"] = data.hex()
                elif fault == "symbol":
                    item["fields"][0]["symbol"] = "no_such_table"
                elif fault == "switch":
                    item["cells"][0] = 0x387  # valid boundary, wrong resume state
                elif fault == "lsda":
                    item["unwind"]["lsda"] = ""
                elif fault == "literal":
                    name = next(n for n in item["literals"] if "switch.table" in n)
                    item["literals"][name] = "00" * 14
                else:
                    item["fields"][2]["addend"] -= 4
                with self.assertRaises(ValueError):
                    V["compare"](self.image, item, "B")

    def test_redirected_slot_and_merged_symbols(self):
        bindings = copy.deepcopy(V["BINDINGS"]["B"])
        bindings["_rjem_sdallocx"][0] = "0x64df4c0"
        with self.assertRaisesRegex(ValueError, "GOT destination"):
            V["compare"](self.image, self.item, "B", bindings)
        changed = copy.deepcopy(self.item)
        one, two = [f for f in changed["fields"] if "9drop_slow" in f["symbol"]]
        one["symbol"] = two["symbol"]
        with self.assertRaisesRegex(ValueError, "symbol mapping"):
            V["C"]["check_rebuild"](self.item, changed)

    def test_reordering_preserves_uses_and_predecessors(self):
        reorder = V["C"]["reorder"]
        joins = "".join(f"  %{i} = phi i64 [ %363, %361 ], [ undef, %358 ]\n"
                        f"  %{i+1} = phi i32 [ %364, %361 ], [ undef, %358 ]\n"
                        for i in V["C"]["PAIRS"])
        stores = "  store i64 %376, ptr %383\n  store i32 %377, ptr %384\n"
        output = reorder(joins + stores)
        self.assertTrue(output.startswith("  %107 = phi i32 [ %364, %361 ], [ undef, %358 ]\n"))
        self.assertTrue(output.endswith("  store i64 %377, ptr %383\n  store i32 %376, ptr %384\n"))
        with self.assertRaisesRegex(ValueError, "PHI edges"):
            reorder(joins.replace("%364, %361", "%364, %358", 1))
