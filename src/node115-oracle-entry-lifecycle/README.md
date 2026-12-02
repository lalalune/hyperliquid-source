# Selected oracle entry lifecycle

This crate models the two observed variant-zero selector keys in a valid ordered flat ring, including normal spare-capacity insertion/removal shifts and the caller's first/latest 12-byte field writes. It accepts preexisting valid variant-one rows as an input premise, so moves preserve opaque existing values. After a successful write, `Entry::timing` subtracts the first timestamp from the latest and reports the selected threshold decision. The ratio gate, tree paths, growth, allocator and code-8 recorder are outside this crate. Original evidence and precise boundaries are in `research/work-items/RE-001-node115-oracle-entry-lifecycle`.

The timestamp layout, leap-second corrections, native branches and independent calendar checks are documented in [the oracle timing packet](../../research/work-items/RE-001-node115-oracle-timestamp-difference/README.md).
