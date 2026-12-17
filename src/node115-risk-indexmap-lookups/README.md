# node115-risk-indexmap-lookups

Independently written Rust (MIT) that rebuilds two node #115 IndexMap lookups
next to the spot clearinghouse code, `0x3c06c10` (`require_row`, contains_key
mapped to `Result<(), E>`) and `0x3c048f0` (`value_of`,
`IndexMap<u64, u64>::get().copied()`). Both compile to the target FDE bytes
modulo relocation fields. Evidence, limits and commands:
`research/work-items/RE-007-node115-risk-indexmap-lookups/README.md`.

`other_*` and `raw_*` functions exist only so the IndexMap helpers stay out
of line as they are in the target; names and types are inferred.
