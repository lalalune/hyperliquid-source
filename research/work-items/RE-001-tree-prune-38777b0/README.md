# RE-001 #3906 · Which spot rows does the tree iterator remove?

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 554c7cfaf056f416925a4ce80f12731772c29c8c. The earlier
[spot prune analysis](../RE-007-risk-spot-prune/README.md) identified the
zero test. This packet compares the entire extraction step and two levels
of removal code from the same Rust build. Only the extraction step is new.

## Reproduce

Run from the repository root with fresh ignored output names. Static only.
The [build](build.sh) uses the pinned Linux rustc 1.95.0 sysroot with
-O, overflow checks, three codegen units, ThinLTO and v0 names. It retains
objects and uses true as linker. No Cargo dependencies or executable needed.
[Offline output](offline.log) includes tool versions and reused source hashes.

```sh
p=research/work-items/RE-001-tree-prune-38777b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" prune-a
bash "$p/build.sh" prune-b
python3 -B "$p/census.py" work/prune-a work/prune-b
t=artifacts/node/115/hl-node
for pair in '38777b0 3877970' '3ce9c80 3cea025' '35ba660 35ba911' '35a50f0 35a53a3'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 "$t"
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate comparisons append --write to the census command. Register
with `python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF VAs, exclusive ends. The call at 0x3ce9ea6 passes the return buffer
and cursor in rdi and rsi, then repeats while the returned tag byte is
nonzero. At 0x38777c2 the step clears the cursor pointer. A null pointer
returns zero. The walk compares the slot to the 16-bit length at node
+0x16a and climbs via the parent and index at +0 and +0x168. The load
at 0x3877828 and OR at 0x387782d use node + 24*i + 0x68 and +0x60.
A zero result branches to 0x38778fd, decrements the count and calls
0x35ba660 at 0x3877929. The step stores the returned pair, restores the
next edge and returns tag one. On nonzero it advances or descends via the
right edge without removing. The caller compares the remaining length to
32 at 0x3ce9ebc.

## Implementation and comparison

[Independent probe](state.rs) uses BTreeMap::extract_if with a borrowed
retention predicate over a representative u64 key and three-word value.
Taking the address of Iterator::next makes the step separately observable.
Sharing removal code with remove_entry keeps the leaf repair helpers
out of line. The spot interpretation comes from the caller chain in
RE-007. The private field types and original choice of retain versus
an explicit extraction loop are unresolved.

| Complete range | FDE record | Raw equal | Equal outside RELA | Role |
|---|---|---:|---:|---|
| 0x38777b0..0x3877970 | 0xe327d4 | 444/448 | 444/444 | ExtractIf::next |
| 0x35ba660..0x35ba911 | 0xddd41c | 681/689 | 681/681 | remove_kv_tracking, existing |
| 0x35a50f0..0x35a53a3 | 0xddcb94 | 635/691 | 635/635 | remove_leaf_kv, existing |

[Raw source](bodies.bin) and [records](census.json) retain target bytes,
helper bytes, FDEs, caller slice and every operand. The sole root mask is
the four-byte R_X86_64_PLT32 field at +0x17a, addend -4. The verifier checks
the resolved destination independently. Both helper calls to leaf removal
use PLT32. Leaf masks are four bytes each for PLT32, PC32 or GOTPCREL
with addend -4. Checks include the memmove import, local destinations,
GOT contents, assertions, panic Locations and paths. All three object
ranges and CFI instruction streams match, with no LSDA. The comparator
rejects shifting by one, shortening, extending, flipping bit zero of each
byte individually, and redirecting the root call straight to leaf removal.

The --cfg tail control retains a row if word zero or word two is nonzero.
It differs only at +124 (0x70 instead of 0x68). A row [0,0,1] is therefore
removed by the target predicate and kept by the control. [0,1,0] reverses
that decision. These are static consequences of the loads.

## Results and limitations

One relocation-qualified dependency window, zero raw-identical windows.
No new credit for the two helper ranges. The next comparison is the full
hybrid caller at 0x3ce9c80 including its small-deque path. Deeper balancing
calls are bound by role and target hash here. Their bodies, dynamic library
implementations, CIE placement, complete data and vtable layout, runtime
behavior and whole-ELF identity remain outside this result. No gate change.
