"""Both nested selector tables and their lower St callees on #115."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-007-node115-dex-registry-sweep-dispatch"
spec = importlib.util.spec_from_file_location("sweep_dispatch", PACKET / "verify.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


class SweepDispatch(unittest.TestCase):
    def test_selectors_and_redirects(self):
        data = sweep.lib.BINARY_PATH.read_bytes()
        self.assertEqual(sweep.lib.digest(data), sweep.lib.EXPECTED_BINARY_SHA256)
        fdes = sweep.lib.load_fde_map()
        stream = io.BytesIO(data)
        node = sweep.ELFFile(stream)
        sweep.check_links(node, fdes)
        with contextlib.redirect_stdout(io.StringIO()):
            sweep.check_dispatch(node, fdes)
            for start, (tag, _, table, arms, _, _) in sweep.DISPATCH.items():
                target = sweep.read(node, start, fdes[start] - start, ".text")
                sweep.check_fields(start, target)
                # Change the outer and inner table, flag write, call displacement,
                # value bound and unsigned branch independently on an in-memory copy.
                for va, name in [(sweep.TABLE + 4*(tag - 20), ".rodata"), (table + 8, ".rodata"),
                                 (arms[2]+8, ".text"), (arms[2]+13, ".text"),
                                 (arms[3]+6, ".text"), (arms[3]+18, ".text")]:
                    section = node.get_section_by_name(name)
                    offset = section["sh_offset"] + va - section["sh_addr"]
                    stream.seek(offset)
                    stream.write(bytes([data[offset] ^ 1]))
                    with self.subTest(tag=tag, va=hex(va)), self.assertRaises(ValueError):
                        sweep.check_dispatch(node, fdes)
                    stream.seek(offset)
                    stream.write(data[offset:offset+1])
