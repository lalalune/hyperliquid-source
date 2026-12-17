"""Registry attribution of the #115 global_constants CGU windows (#3909).

The owner of each body comes from the symbol of its counterpart in the committed
RE-015-node115-constants-cgu-order build. Upstream generic instances emitted into
this CGU must carry a `dependency` tag and stay out of first-party counts.
"""

from __future__ import annotations

import copy
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
# mov rdi,[rsi]; mov rax,[rsi+8]; mov rax,[rax+0x18]; lea rsi,[rip+d32]; mov edx,imm32; jmp rax
THUNK_HEAD = bytes.fromhex("488b3e488b4608488b4018488d35")

RECORDS = ROOT / "research/work-items/RE-015-node115-constants-cgu-order/records.json"
CGU = (0x1772F80, 0x1778AD7)
# FnOnce::call_once here is the body of the STATIC_CONFIG initializer closure, which is
# global_constants code (README of the cgu-order packet, item 3).
CLOSURE_BODY = 0x17785F0
OWNERS = (
    ("global_constants", None),
    ("3std4sync4once", "rust-std"),
    ("vtable.shim", "rust-std"),  # vtable entry of the Once::call_once_force closure
    ("5alloc6string", "rust-alloc"),
    ("serde_core..de..Expected", "vendored-crates"),
    ("strum..ParseError", "vendored-crates"),
    ("serde_json", "vendored-crates"),
    ("_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display", "rust-core"),
    ("_ZN4core3str", "rust-core"),
)


def owner(row):
    if int(row["node_va"], 16) == CLOSURE_BODY:
        return None
    for fragment, dependency in OWNERS:
        if fragment in row["our_symbol"]:
            return dependency
    raise AssertionError("no attribution rule for " + row["our_symbol"])


def misattributed(windows, rows):
    by_start = {int(r["node_va"], 16): r for r in rows}
    return [
        hex(w["start"])
        for w in windows
        if w["start"] in by_start and w.get("dependency") != owner(by_start[w["start"]])
    ]


class ConstantsCguAttribution115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads(RECORDS.read_text())["rows"]
        cls.all = [w for w in load_registry(ROOT)["windows"] if w.get("component") == "constants"]
        shard = json.loads((ROOT / "research/byte-windows/fp-constants.json").read_text())
        cls.shard = [w for w in shard["windows"] if CGU[0] <= w["start"] < CGU[1]]

    def test_shard_windows_follow_symbol_owner(self):
        self.assertEqual(misattributed(self.shard, self.rows), [])
        self.assertEqual(sum("dependency" in w for w in self.shard), 10)

    def test_progress_counts_exclude_dependencies(self):
        """Progress may lag a newly registered window but never claim more than the registry."""
        own = [w for w in self.all if "dependency" not in w]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["constants"]
        self.assertLessEqual(row["raw_equal_bodies"], sum(w["relocations"] is None for w in own))
        self.assertLessEqual(row["raw_equal_bodies"] + row["normalized_only_bodies"], len(own))
        self.assertFalse(row["gates"]["identity"])

    def test_untagged_and_wrongly_tagged_windows_are_rejected(self):
        bad = copy.deepcopy(self.shard)
        trim = next(w for w in bad if w["start"] == 0x1778840)
        del trim["dependency"]
        own = next(w for w in bad if w["start"] == 0x1772FA0)
        own["dependency"] = "rust-core"
        self.assertEqual(sorted(misattributed(bad, self.rows)), ["0x1772fa0", "0x1778840"])

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_expecting_thunks_name_a_constants_type(self):
        """Equal masked bytes do not identify the visitor; the referenced string does."""
        raw = NODE.read_bytes()
        secs = {s["name"]: s for s in sections(raw)}
        shift = {n: secs[n]["offset"] - secs[n]["address"] for n in (".text", ".rodata")}

        def message(va):
            body = raw[va + shift[".text"] : va + shift[".text"] + 25]
            if body[:14] != THUNK_HEAD:
                return None
            at = va + 18 + struct.unpack_from("<i", body, 14)[0] + shift[".rodata"]
            return raw[at : at + struct.unpack_from("<I", body, 19)[0]]

        own = {w["start"]: message(w["start"]) for w in self.all
               if "dependency" not in w and w["end"] - w["start"] == 25}
        # RE-001-node115-foundation-fde-twins gives a twin its sibling's component by rule and
        # marks destinations unverified. This one is not a constants body and is not counted
        # in progress.json.
        own.pop(0x24202C0, None)
        self.assertEqual(own, {0x46DDB50: b"enum Chain", 0x57D1BB0: b"enum Chain"})
        # Same masked bytes, other types: these were once counted for constants.
        self.assertEqual([message(a) for a in (0x3F14770, 0x24202C0, 0x42296F0, 0x5942650)],
                         [b"byte array", b"enum Entry", b"enum Entry", b"enum Entry"])


if __name__ == "__main__":
    unittest.main()
