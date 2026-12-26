#!/usr/bin/env python3
"""TLS/IFUNC .got slots (DTPMOD64/DTPOFF64/TPOFF64/IRELATIVE) are collected."""
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "plt_got", ROOT / "research/work-items/RE-002-i11363-plt-init-fini-got/build_and_verify.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class GotRelaTypes(unittest.TestCase):
    def test_tls_and_irelative_got_slots_collected(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            pkt = repo / "research/work-items/RE-001-node115-i3929-b"
            pkt.mkdir(parents=True)
            loader = struct.pack("<QQq", 0x64EE170, (1 << 32) | 7, 0)
            (pkt / "loader.bin").write_bytes(loader)
            (pkt / "candidates.json").write_text(json.dumps({"data_windows": [
                {"section": ".rela.plt",
                 "source": {"path": "loader.bin", "offset": 0, "length": len(loader)}}]}))
            windows = [{"start": hex(0x10000 + i), "label": "ARGV_INIT_ARRAY init_wrapper"}
                       for i in range(168)]
            windows.append({"start": "0x20000", "label": "crtbeginS.o __do_global_dtors_aux"})
            (repo / "research/byte-windows.json").write_text(json.dumps({"windows": windows}))
            # 1400 plain RELATIVE GOT slots (clears the >=1350 floor) plus one
            # slot of each TLS/IFUNC type at the end of .got.
            entries = [(MOD.GOT_VA + 8 * i, 8, 0x10000) for i in range(1400)]
            special = {}
            for j, rt in enumerate((16, 17, 18, 37)):
                slot = MOD.GOT_VA + 8 * (1400 + j)
                special[rt] = slot
                entries.append((slot, rt, 0))
            raw = b"".join(struct.pack("<QQq", *e) for e in entries)
            (repo / "rela.bin").write_bytes(raw)
            shard = "research/data-windows/synthetic.json"
            (repo / shard).parent.mkdir(parents=True, exist_ok=True)
            (repo / shard).write_text(json.dumps({"data_windows": [
                {"section": ".rela.dyn",
                 "source": {"path": "rela.bin", "offset": 0, "length": len(raw)}}]}))
            (repo / "research/data-windows.json").write_text(json.dumps({"shards": [shard]}))
            inputs = MOD.collect_forward_inputs(repo)
            for rt, slot in special.items():
                self.assertIn(slot, inputs["got_slots"], f"relocation type {rt} slot dropped")


if __name__ == "__main__":
    unittest.main()
