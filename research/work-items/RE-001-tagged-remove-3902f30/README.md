# RE-001 #3906 · Tagged BTreeMap removal at 0x3902f30

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9a8b13e0d1. Does the key order reconstructed from the
[0x38859c0 promotion](../RE-001-ring-rows-3884c80/) also explain the
tree branch of [0x3ce49a0 removal](../RE-001-node115-alt-l1map-ops/)?

## Reproduce

Use two fresh directories under work/. [build.sh](build.sh) compiles
[lib.rs](lib.rs) against the Rust 1.95.0 sysroot with the existing
compile-only allocator shim. The rlib and ThinLTO driver use eight
codegen units, overflow checks and v0 mangling. The linker is true.
No linked image or captured code runs. [offline.log](offline.log)
records versions, input hashes and replay output.

```sh
p=research/work-items/RE-001-tagged-remove-3902f30
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" remove-a
bash "$p/build.sh" remove-b
python3 -B "$p/census.py" work/remove-a work/remove-b
for pair in '3ce49a0 3ce4c5b' '3cdf1a0 3cdf6a6' '3902f30 390318a' '35b9790 35b9a9f' '35b13f0 35b1c58'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `--write` on the census command to regenerate raw results.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

0x3ce49b7 tests the first word with a zero-minus-word comparison.
On signed overflow it passes the tree at +8 to 0x3902f30 at 0x3ce49c7.
The other branch calls 0x455bfa0 at 0x3ce49db. The same search target
appears at 0x3cdf335 before the promotion call at 0x3cdf38d.

0x3902f5a splits on the low bit of the key tag. Each scan reads the
count at node +626 and advances by 16 bytes. For equal tags the short
path subtracts bytes at +1. The long path compares unsigned words at +8
first, then zero-extended bytes at +1. On descent the indexed child array
starts at +632. A missing root or exhausted leaf writes 2 at result +0.

On equality 0x39030af calls 0x35b9790 and 0x39030c9 decrements map length.
If the helper signals a root collapse, the first child replaces the root,
height drops by one, the child's parent at +176 is cleared and the old
node is freed with size 728. The error paths reference map/entry.rs
614:42 and node.rs 618:9. The latter asserts positive height. On the
ordinary success path a tag and 32 bytes are returned.

## Comparison and controls

| Role | Full ELF extent, exclusive end | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Remove | 0x3902f30..0x390318a | 0xe37dd8 | 574/602 | 574/574 |
| Track | 0x35b9790..0x35b9a9f | 0xddd32c | 775/783 | 775/775 |
| Leaf | 0x35b13f0..0x35b1c58 | 0xddcd74 | 2080/2152 | 2080/2080 |

The Rust model uses a short boolean or a long word followed by a
three-way choice, with an optional four-word value. The two-word tuple
stand-in used for the outer caller yields a 425-byte remove body. This
distinguishes two equally wide key layouts inside the callee.

[bodies.bin](bodies.bin) retains the unlinked root. [census.json](census.json)
retains the target, both helper pairs, field bindings and the failed control.
Each STT_FUNC spans its complete FDE length. CFI agrees and none has an
LSDA. The root has seven four-byte fields with addend -4, one PLT32, three
GOTPCREL and three PC32. Replay checks the direct targets, relative slots,
memory imports, assertion bytes and source locations. It rejects a shift,
either length change and a bit flip at every byte of the root and tracking
helper. Redirecting the root call to the leaf passes masked equality and
fails destination checking.

Only 0x3902f30 is registered. Both callees already have windows. Exact
source types, deeper balancing routines, allocator and panic code, CIE
placement, unrelated data and vtables, runtime and whole-node identity
remain outside this comparison. No first-party or gate credit.
