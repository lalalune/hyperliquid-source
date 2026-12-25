"""RE-008 #3926. The snapshot of the execution state, 0x2af6580, as a whole #115 FDE.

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
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x2af6580, 3020, "snapshot of the execution state", r"^_ZN4exec10Validators8snapshot17h")]
base.tcp.LOCATIONS = base.LOCATIONS = {}
base.TEMPLATES = {}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"btree\.\.map\.\.Iter.*9next_back #1$", 0x239a110), (r"btree\.\.map\.\.Iter.*9next_back #2$", 0x239a690),
    (r"BTreeSet.*FromIterator.*9from_iter", 0x22bad90), (r"BTreeMap.*4drop", 0x246e3a0),
    (r"L1Map.*FromIterator.* #1$", 0x2cfb470), (r"L1Map.*FromIterator.* #2$", 0x2cfd5b0),
    (r"4exec4view4view", 0x24b7700), (r"4node7project", 0x64e74f0), (r"8grow_one.* #1$", 0x64e74e8), (r"8grow_one.* #2$", 0x64e74f8),
    (r"drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$LP\$u64\$C\$alloc", 0x2aa42e0), (r"drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$LP\$u64\$C\$node", 0x2a9dc20),
    (r"drop_in_place\$LT\$node\.\.Projection", 0x2abd2a0), (r"drop_in_place.*Option.*l1_map\.\.L1Map", 0x2a9eec0),
    (r"panic_in_cleanup", 0x64df4c0), (r"^_Unwind_Resume", base.RESUME),
)]
LIB, MAP = "exec/lib.rs", "bl/l1_map.rs"
# One group of edits per control. Each must change the function.
base.CONTROLS = {
    "no step between the two collections of the peers": [(LIB, ".into_iter().map(|(k, v)| (k, v)).collect()\n", ".into_iter().collect()\n")],
    "the round of a removed set read through the reference": [
        (LIB, "for (&round, set)", "for (round, set)"), (LIB, "round <= *first", "round <= first"), (LIB, "removed.push((round,", "removed.push((*round,")],
    "the signers borrowed in the loop": [(LIB, "        let signers = &state.signers;\n", ""), (LIB, "epoch, signers)));", "epoch, &state.signers)));")],
    "the round declared after the view": [(LIB, "pub struct Snapshot {\n    pub round: u64,\n", "pub struct Snapshot {\n"), (LIB, "    pub view: View,\n}", "    pub view: View,\n    pub round: u64,\n}")],
    "the borrowed map iterator a plain enum": [
        (MAP, "pub struct Iter<'a, K, V>(Rows<'a, K, V>);\nenum Rows<'a, K, V>", "pub enum Iter<'a, K, V>"),
        (MAP, "match &mut self.0 {\n            Rows::Small(rows) => rows.next().map(|(k, v)| (k, v)),\n            Rows::Large(rows) => rows.next(),",
              "match self {\n            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),\n            Self::Large(rows) => rows.next(),"),
        (MAP, "match &mut self.0 {\n            Rows::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),\n            Rows::Large(rows) => rows.next_back(),",
              "match self {\n            Self::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),\n            Self::Large(rows) => rows.next_back(),"),
        (MAP, "Iter(match self {\n            Self::Small(rows) => Rows::Small(rows.iter()),\n            Self::Large(rows) => Rows::Large(rows.iter()),\n        })",
              "match self {\n            Self::Small(rows) => Iter::Small(rows.iter()),\n            Self::Large(rows) => Iter::Large(rows.iter()),\n        }")],
}

if __name__ == "__main__":
    base.main()
