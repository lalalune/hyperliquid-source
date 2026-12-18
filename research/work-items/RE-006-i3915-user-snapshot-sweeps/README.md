# RE-006 #3915 · How does a reason-12 sweep traverse a changing book?

Component `orderbook`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `ea08a1903171829b6915179c1412e7798c29d2c8`. Four complete
FDE comparisons remain unmatched. No registration or gate change.

## Reproduce

Run from the repository root on Linux x86-64. [Offline log](offline.log)
includes tool versions, tests and full-body measurements. Only the freshly
compiled host tests execute. No captured executable is run.

```sh
p=research/work-items/RE-006-i3915-user-snapshot-sweeps
mkdir -p work
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p/sweep.rs"
python3 "$p/verify.py" >work/snapshot-replay.log
diff -u "$p/offline.log" work/snapshot-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x58f9f90 --stop-address=0x58fabc7 artifacts/node/115/hl-node
```

Initial recording used `python3 "$p/verify.py" --write >"$p/offline.log"`.
Each of two fresh work directories receives [sweep.rs](sweep.rs) and
the hash-checked `src/node115-base/src/l1_map.rs`. The build uses only std.
The verifier runs the following commands there.

```sh
rustc +1.95.0 --edition 2024 --test sweep.rs -o tests
./tests --test-threads=1
rustc +1.95.0 --edition 2024 --crate-type rlib -Ccodegen-units=256 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Csave-temps -Cllvm-args=-inline-threshold=190 sweep.rs
```

## Evidence

Coordinates below are ELF VAs. The verifier decodes each incoming call
from its enclosing FDE. Ends exclude alignment.

| Caller FDE / call | Sweep range | Cancel at +0x253 | Normal tree / ring drop | Unwind drop |
|---|---|---|---|---|
| 0x55c46c0 / 0x55c48c4 | 0x58f9f90..0x58fa297 | 0x58f40f0 | 0x52472e0 / 0x585f7a0 | 0x5949fa0 |
| 0x54ca190 / 0x54ca2f4 | 0x58fa2a0..0x58fa5a7 | 0x58f43e0 | 0x524c780 / 0x585f000 | 0x5949f30 |
| 0x55c49c0 / 0x55c4bc4 | 0x58fa5b0..0x58fa8b7 | 0x58f46b0 | 0x52472e0 / 0x585f7a0 | 0x5949fa0 |
| 0x54c9c70 / 0x54c9dd4 | 0x58fa8c0..0x58fabc7 | 0x58f49a0 | 0x524c780 / 0x585f000 | 0x5949f30 |

The comparison at +0x26 uses book+0xe8. The overflow branch checks
book+0x100 for zero before cloning the tree at +0x59. The other path
clones a ring at +0x6f. The ring loop at +0x1e0 switches spans at the
end of the first one and steps by 0x70. The tree advances via 0x5135280.
Both reach +0x22d, copying bytes 16..19 then 0..15 of the key. The
call passes the original book, a pointer to that copy, EDX=1, the two
saved input pointers and R9D=12. The loop reloads the iterator tag
at +0x258. The failure path at +0x2ec invokes cleanup on the snapshot.

## Implementation and comparison

The Rust interpretation is a cloned hybrid map traversed while the original
is mutated. It uses this repository's MIT [row layout](../RE-001-node115-l1map-key20-rows/rows.rs),
[iterator pattern](../RE-006-i3915-twap-sweep/sweep.rs) and
[per-user cancellation](../RE-006-i3915-borrowed-user-cancel/book.rs).
The nested value types project layout and drop behavior. Selection and
unlink are separate Rust ABI imports, with test-only implementations.
The journal and exchange are opaque at the sweep boundary. Tests cover
a wrapped ring, tree, empty and singleton cases, sizes 31/32 and 63/64/65,
ordered keys and IDs, repeated calls, insertion during traversal and a
panic during the second user's removal. These are synthetic checks.

[Raw symbol](raw.bin) is 775 bytes. [Placed candidates](placed.bin)
concatenate four copies in table order. [Comparison](comparison.json)
contains every raw delta, source relocation and destination, remaining
instruction pairs and helper records. The 14 RELAs per copy use -4
addends. Destinations are taken from #115, including the panic
Location for alloc's btree/map.rs at 306:46. The verifier checks target
dynamic pointers and the unwind PLT slot. The source panic data object
itself remains unverified. No bytes outside those fields are changed.

Each copy has 699/775 raw and 747/775 placed equal bytes. Across the four
FDEs that is 2,796/3,100 raw and 2,988/3,100 placed. All 185 instruction
boundaries per copy agree. Each remaining difference is a one-byte
RSP displacement. The diagnostic checks the following split explicitly.

| Use | Rust stack offset | #115 stack offset | Differences per copy |
|---|---|---|---:|
| Ring clone, +0x6a through +0x87 | +0x50 | +0x08 | 4 |
| Snapshot after the clone | +0x10 | +0x08 | 19 |
| Spilled capacity | +0x08 | +0x28 | 5 |

At +0x83 both sides finish reading the temporary before storing at
+0x88. The source reuses its temporary for the iterator starting at
+0x182. The target reuses it for the snapshot. The displacements are
retained in full. Neither a raw match nor a relocation-only match results.
For each FDE the check rejects 775 one-byte changes, 14 wrong destinations,
truncation, an omitted relocation, a wrong kind and a wrong addend.

The 32-byte CIE, 84-byte FDE and 52-byte LSDA agree after placing the CIE
link, personality, start and LSDA references. Each exceptional map drop
calls the same ring drop and tail-jumps to the same tree drop as the
normal path. Both triples reproduce after placing their own compiler
relocations, covering six distinct helpers (203, 262 and 102 bytes per
family). These previously registered dependencies receive no new credit.

## Results and limitations

The local tree and ring clones measure 1,247 and 1,281 bytes against
1,386 and 1,168. Tree next measures 508 against 540. Local cancellation
measures 756 against 740 or 708. Other packets compare the
[copied](../RE-006-i3915-book-user-cancel/README.md) and
[borrowed](../RE-006-i3915-borrowed-user-cancel/README.md) paths separately.
The calling convention here cannot distinguish their internal ownership.
Transitive helper behavior, complete data and vtable closure, the full
component denominator and ELF identity remain open. Next isolate the
clone temporary's lifetime relative to the iterator during stack coloring.
