# RE-001 #3906 · Margin tier subtree clone at 0x3921d90

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Can the same 32-byte tier representation reproduce
the scalar recursive loop and both physical slices of the deque?

## Observations

The [owned table parent](../RE-007-i3916-risk-rebuild-owned-tiers/)
0x38b4cb0..0x38b4e11 tests the storage word at 0x38b4d08. On signed
overflow it checks length at +24, reads the root at +8 and height at
+16, and calls 0x3921d90 at 0x38b4d2c for a populated tree. The flat
path passes the storage address to 0x458a390 at 0x38b4d47.

The recursive clone allocates 552-byte internal nodes and 456-byte
leaves. Node offsets are +352 for the parent, +360 for keys, +450
for the count and +456 for edges. The first recursive call is at
0x3921dc2. From 0x3921e88 the internal loop reads the byte at value
+24, then words at +16, +0 and +8, saving the byte and third word on
the stack across 0x3921eaf. The leaf loop from 0x3922031 reads three
scalar words then the byte. Both paths advance by 32 bytes.

## Inference and controls

[lib.rs](lib.rs) uses a word key, an optional word as a stand-in for
the 16-byte prefix, a deduction word and a nonzero leverage byte.
The latter two offsets are supported by the [tier consumers](../../../src/clearinghouse/src/margin_tiers.rs).
The prefix semantics and valid bit patterns are unknown. This is a
compiler comparison only. Do not decode captured rows into this model.

The [SLP experiment](../RE-001-i11391-w16n23-risk-slp/) recorded a
985-byte miss. Here the clone visits leverage and deduction before
mapping a borrowed prefix to an owned value. Changing just that map
to direct Option::clone with the same types and flags emits 980 bytes.
The two expressions have the same Rust semantics for this model.
The bytes distinguish emission under this recipe without establishing
original syntax or proving that the target really stored an Option.

| Role | ELF extent, exclusive end | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Tree | 0x3921d90..0x392219d | 0x12261ac | 945/1037 | 945/945 |
| Deque | 0x458a390..0x458a728 | 0x12b1e98 | 876/920 | 876/876 |

Two fresh builds agree. [bodies.bin](bodies.bin) retains the unlinked
tree. [census.json](census.json) retains raw target bytes, the control,
helper comparisons, caller, operands and unwind records. The tree
excludes only 23 nonoverlapping four-byte compiler relocation fields
with addend -4. Both recursive calls are fixed. Replay checks field
destinations, symbols, indirect slots, imports, assertion and location
data, CFI and applicable LSDA. It rejects a one-byte shift, short and
long lengths and a bit flip at each byte including relocation fields.

Only the tree is registered. The deque and destructor already have
windows. This build misses the destructor at 0x38f0b50 (849 versus
139 bytes). Its calls are checked as destinations. Transitive fold
bodies, allocator identity, other data, vtables, original build
boundaries, linked unwind placement and whole-ELF identity remain
open. No first-party or acceptance change.

## Reproduce

Run at the root with fresh build names. [build.sh](build.sh) uses
Rust 1.95.0, four codegen units, ThinLTO, overflow checks, v0 symbols
and the existing allocator shim. The linker is true. No captured or
probe code runs. See [offline.log](offline.log) for versions and hashes.

```sh
p=research/work-items/RE-001-tier-clone-3921d90
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" tier-a
bash "$p/build.sh" tier-b
python3 -B "$p/census.py" work/tier-a work/tier-b
for pair in '38b4cb0 38b4e11' '3921d90 392219d' '458a390 458a728' '38f0b50 38f0bdb'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Add `--write` to the census command to regenerate retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
