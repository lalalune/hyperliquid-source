"""Specialize the MIT batch 14 probe. Write only to the build directory."""
from pathlib import Path

here = Path(__file__).resolve().parent
base = here.parent/"RE-008-node115-consensus-identity-batch-14/source/consensus_types.rs"
s = base.read_text()
s = s[:s.index("/// The set of signing validators")] + s[s.index("impl Qc {"):]
for before, after in [
    ("Entries::Large(entries) => next_large(entries)", "Entries::Large(entries) => entries.next()"),
    ("pub type Stakes = L1Map<Address, u64>;", (here/"collect.rs").read_text()),
    ("stakes.contains_key(a) && stakes.contains_key(b)", "member(stakes, *a) && member(stakes, *b)"),
    ("pub struct Signature {", "pub struct Signature {\n    #[cfg(timeout)]\n    pub round: u64,"),
]:
    assert s.count(before) == 1
    s = s.replace(before, after)
Path("model.rs").write_text(s)
Path("cloned.rs").write_text(s.replace("keys().copied().collect()", "cloned_keys().collect()"))
