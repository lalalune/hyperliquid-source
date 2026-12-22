# RE-007 · #3916 · Mark-price diagnostics at 0x366cc80

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [Rust example](../../../src/node115-risk-mark-clear/examples/mark_ranges.rs)
uses the original owner prefix, display types and locked jemalloc dependency.
It clears the Mark vector, preserves the other lists and appends a diagnostic
per original row. The owner beyond the observed prefix remains unknown.

## Observations

The call at `0x447ad3a` selects the entire 412-byte FDE at
`0x366cc80..0x366ce1c`. The [first build](../RE-007-node115-risk-mark-clear/README.md)
had 405 bytes. The [next build](../RE-007-node115-m-risk-a/README.md) reached
412 but used an unsigned greater-or-equal branch at 10,000. Node #115 uses
unsigned greater-than at 9,999. Both leave keys below 10,000 unchanged, add
100,000 up to and including 99,899,999 and use the maximum u32 from
99,900,000 on. Two half-open Rust ranges and a cold hint on the middle arm
reproduce both comparison bytes at offsets 143 and 147. This identifies
one sufficient source expression. The original source spelling is unknown.

The new compiler object and linked example each match 372 of 412 bytes raw
and all 372 outside the same ten four-byte displacement fields. The
[records](records.json) list every field, ELF relocation and target address.
The diagnostic template in the compiler object equals all 60 bytes at
`0x43af28`. Independent object and linked comparisons agree with the
normalized target CIE (32 bytes), call frame program including augmentation
(68 bytes), personality, 21-byte cleanup table and empty type list. This
uses [the repository comparator](../../../tools/unwind_compare_115.py),
which separates section placement and personality addresses from their
decoded content. Linked call destinations, other helpers and the full ELF
remain open. No new range or gate is claimed.

## Controls and replay

The checker flips each of the 372 fixed bytes separately, removes each of
the ten relocation entries in turn and mutates the CIE, frame program and
exception table. The Rust cases check both diagnostic sources, the empty
path, both sides of the cutoffs, a key above u32, the u64 maximum, retained
messages, other lists and repeated clearing.

The [log](offline.log) contains output from clean Linux x86-64 builds at
`84d77e6a4d2e5951a2e3054d2f1e5e87b1985b6d` with the example and comparison
added. Cargo gives the two Rust Display symbols and the anonymous template
different hash suffixes in separate worktrees. The comparison allows just
those three name variations after reading the actual object and binding the
template contents. Raw symbols and report hashes are logged. Compiled body
bytes, unwind fields, offsets, relocation types and targets are unchanged.
Only the independently built tests execute. The captured node is read as data.

From the repository root with Rust 1.95.0, pyelftools and the project analysis
environment, run the following commands.

```sh
p=research/work-items/RE-007-node115-mark-price-ranges
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/compare.py"
bash "$p/build.sh"
```
