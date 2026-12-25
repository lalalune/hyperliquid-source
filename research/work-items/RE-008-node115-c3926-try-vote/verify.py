"""RE-008 #3926. The consensus vote on a proposal, 0x2e07a00, as a whole #115 FDE.

Uses the checks of the peer supervisor packet with the tables below: stored body, two clean offline builds, corruptions of
the body, operands and constants, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

LATE, PAUSE = 0x459518, 0x459038
base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x2e07a00, 3397, "vote on a proposal", r"^_ZN4node5state5State8try_vote17h[0-9a-f]{16}E$")]
base.LOCATIONS = base.tcp.LOCATIONS = {}  # no panic of its own
base.TEMPLATES = {}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"btree.*Iter.*Iterator.*4next", 0x238f9a0), (r"BTreeMap.*3get.* #1$", 0x243cbb0), (r"BTreeMap.*3get.* #2$", 0x243cac0),
    (r"BTreeMap.*3get.* #3$", 0x243c7c0), (r"16binary_search_by #1$", 0x24c5ba0), (r"16binary_search_by #2$", 0x24c9aa0),
    (r"16binary_search_by #3$", 0x24c58a0), (r"BTreeMap.*4drop", 0x246fa80), (r"5state9digest_of", 0x57e8d40),
    (r"4Pool5batch", 0x2e1f740), (r"4Pool7request", 0x2e20050), (r"4Pool9ancestors", 0x2e20b00), (r"5state4sign", 0x2786530),
    (r"Block.*5clone", 0x2e32e60), (r"6Policy5check", 0x64e8688), (r"4Vote3new", 0x64e86e0), (r"8Selector6stakes", 0x64e64b0),
    (r"6Stakes12contains_key", 0x64e86e8), (r"8Selector6leader", 0x64e86f0), (r"4Time13seconds_since", 0x64e1278),
    (r"4Time5after", 0x64e1018), (r"16cached_arguments", 0x64e0b20), (r"RawVec.*8grow_one", 0x64e86d8), (r"3vec16Vec.*8push_mut", 0x2e223f0),
    (r"drop_in_place.*types\.\.Error", 0x2dfa490), (r"drop_in_place.*types\.\.Parent", 0x2dfc290),
    (r"drop_in_place.*types\.\.Block", 0x2dfa460), (r"drop_in_place.*state\.\.Message", 0x2df9a70),
    (r"^memcpy", 0x64df508), (r"_rjem_sdallocx", 0x64df4a0), (r"panic_in_cleanup", 0x64df4c0), (r"^_Unwind_Resume", base.RESUME),
)]
NODE, TYPES = "node/lib.rs", "bl/types.rs"
ADMIT = """        if let Some(by) = self.nonces.get(&(batch.signer, batch.nonce)) { return Err(Error::NonceTaken { batch: *hash, by: *by }); }
        self.policy.check(hash, batch)
"""
base.CONTROLS = {
    "admission as a method of the pool": [
        (NODE, "admit(&self.nonces, &self.policy, &hash, batch)", "self.admit(&hash, batch)"),
        (NODE, "    fn choose(", "    fn admit(&self, hash: &Hash, batch: &Batch) -> Result<(), Error> {\n" + ADMIT + "    }\n    fn choose(")],
    "a committed round ends the vote": [(NODE, "if at.round() <= self.committed_round { break; }", "if at.round() <= self.committed_round { return Ok(None); }")],
    "committed batches tested first": [(NODE, "if seen.contains(&hash) || self.committed.contains(&hash)", "if self.committed.contains(&hash) || seen.contains(&hash)")],
    "the size limit itself refused": [(NODE, "size > 5_000_000", "size >= 5_000_000")],
    "equal times accepted": [(NODE, "at.time <= parent.time()", "at.time < parent.time()")],
    "a plain saturating sum": [(NODE, "            let (total, overflow) = size.overflowing_add(bytes);\n            size = if overflow { size.saturating_add(bytes) } else { total };\n",
                                "            size = size.saturating_add(bytes);\n")],
    "the round without a closure": [(TYPES, "self.with_round(|round| round.saturating_add(1))", "self.parent.round().saturating_add(1)")],
}


def main():
    nat = base.Native()
    require = base.require
    require(struct.unpack("<d", nat.im.read(LATE, 8)) == (3.5,) and struct.unpack("<d", nat.im.read(PAUSE, 8)) == (0.05,), "seconds")
    base.main()


if __name__ == "__main__":
    main()
