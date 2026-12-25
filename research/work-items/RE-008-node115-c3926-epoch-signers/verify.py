"""RE-008 #3926. The projection of one epoch for the published execution state, 0x4dff980, as a whole #115 FDE.

Uses the checks of the peer supervisor packet with the tables below: stored body, two clean offline builds, corruptions of
the body and operands, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x4dff980, 482, "projection of an epoch", r"^_ZN4node7project17h")]
base.tcp.LOCATIONS = base.LOCATIONS = {}
base.TEMPLATES = {}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"5stake7weights", 0x64e8d08), (r"spec_from_iter.*9from_iter", 0x5b8bda0), (r"L1Map.*9from_rows", 0x4dc0200),
    (r"BTreeSet.*FromIterator.* #1$", 0x451f060), (r"BTreeSet.*FromIterator.* #2$", 0x5347960),
    (r"drop_in_place.*l1_map\.\.L1Map", 0x4de9020), (r"panic_in_cleanup", 0x64df4c0), (r"^_Unwind_Resume", base.RESUME),
)]
NODE, MAP = "node/lib.rs", "bl/l1_map.rs"
SIGNERS = "signers.signers(&epoch.active).into_iter().collect();"
# One group of edits per control. Each must change the function.
base.CONTROLS = {
    "the signers mapped in the function itself": [(NODE, SIGNERS, "epoch.active.iter().map(|v| signers.signer(v)).collect::<BTreeSet<_>>().into_iter().collect();")],
    "the signers collected once": [(NODE, SIGNERS, "signers.signers(&epoch.active);")],
    "the weights not collected again": [(NODE, "stake::weights(&epoch.stakes, chain).into_iter().collect();", "stake::weights(&epoch.stakes, chain);")],
    "the signers before the weights": [(NODE, "    let weights = stake::weights(&epoch.stakes, chain).into_iter().collect();\n    let signers = " + SIGNERS,
                                        "    let signers = " + SIGNERS + "\n    let weights = stake::weights(&epoch.stakes, chain).into_iter().collect();")],
    "the map iterator a plain enum": [
        (MAP, "pub struct IntoIter<K, V>(Forms<K, V>);\nenum Forms<K, V>", "pub enum IntoIter<K, V>"),
        (MAP, "match &mut self.0 {\n            Forms::Small(rows) => rows.next(),\n            Forms::Large(rows)", "match self {\n            Self::Small(rows) => rows.next(),\n            Self::Large(rows)"),
        (MAP, "IntoIter(match self {\n            Self::Small(rows) => Forms::Small(rows.into_iter()),\n            Self::Large(rows) => Forms::Large(rows.into_iter()),\n        })",
              "match self {\n            Self::Small(rows) => IntoIter::Small(rows.into_iter()),\n            Self::Large(rows) => IntoIter::Large(rows.into_iter()),\n        }")],
}

if __name__ == "__main__":
    base.main()
