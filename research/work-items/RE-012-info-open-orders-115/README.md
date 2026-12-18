# RE-012 #3921 · Where does the open order limit apply across DEXs?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 01977902f9. Static inspection and independent Rust compilation only.
All addresses are ELF virtual addresses with exclusive ends.

## Evidence

The [reply study](../RE-012-i3929-open-orders-reply/) identified the
two requests. [census.py](census.py) checks the calls in both timing
paths against the target. At 0x2a4ae04 and 0x2a4b1fc openOrders calls
0x297ae90, which sets the stack flag to zero and calls the shared
reader at 0x297af05. At 0x2a3dc83 and 0x2a3dd8b frontendOpenOrders
calls it directly with flag one. All three pass usize::MAX in r9.

The reader tests the flag at 0x2b7c4cd. Only the frontend path calls
the address predicate via 0x64e5ae8 → 0x421a520. A true result replaces
the limit with 100 at 0x2b7c4f3. An exact eight-byte ALL_DEXS selects
the vector at state +0x1330. Otherwise the lookup via 0x64e6a68 →
0x446af70 returns a DEX reference at +8 for tag 0x1a2 or propagates
a 112-byte error representation. The one-DEX path copies the 20-byte
key and passes the DEX index at +0x50 and the limit to 0x2c6f300.

On the all-DEX path 0x2b7c62a calls 0x23477a0, which calls the
specialized iterator at 0x23477bf and 0x2347954. At 0x229aff8 a
zero remaining count terminates before accessing either inner iterator.
Otherwise 0x229b004 decrements the outer count at +0x68. Each new
DEX advances by 0x510. Both calls to 0x2c6f300 use the original
limit through +0x60. Thus the frontend restriction bounds the combined
result even when multiple DEXs have rows. This is separate from the
all-ones key check within the single-DEX helper. Empty vectors are
dropped before advancing. The front and back pointers advance by
168 per order. The latter iterator is consulted after outer exhaustion.

## Implementation and comparison

[rows.rs](rows.rs) models the caller and its flat_map and take closure.
The iterator is allocated to info-api because it contains the DEX
stride, index, address copy and both single-DEX queries. The
[ownership study](../RE-001-node115-seven-component-closure/members.tsv)
also traces its sole caller back to this reader. Opaque fields, error
variants, names and original type boundaries remain inferred.

| Complete FDE | Raw equal | RELA fields | Placed equal | Unique among |
|---|---:|---:|---:|---:|
| 0x2b7c4b0..0x2b7c649 | 394/409 | 4 | 409/409 | 62 |
| 0x229afe0..0x229b264 | 609/644 | 10 | 644/644 | 76 |

[bodies.bin](bodies.bin) holds the unlinked bodies. [census.json](census.json)
records all bytes, field offsets and symbols. Only four-byte PLT32
and GOTPCREL fields are excluded in the same-size single-start FDE
search. Placement uses destination or slot minus four minus field VA.
No placed byte is masked. Moving any destination by one, flipping
an opcode or mutating the selected guards and offsets fails. Changing
the final S to an underscore leaves exactly one placed difference at
+0x5b. Applying the predicate regardless of the flag gives 401 bytes.
The reader has four extra trailing zero bytes in object CFI and no
LSDA. Iterator CFI and all six LSDA sites agree. Its three landing
pads clear an inner iterator before resuming unwind.

The IntoIter destructor at 0x28287a0 and order destructors 0x277fc00
and 0x230af10 also match after placement including their distinct
recursive edges. All three have matching CFI and LSDA sites and are
already registered elsewhere. No additional credit. Neither new body
has a vtable or external data reference beyond its call slots.

## Gaps

The Vec collector is 967 versus 1,013 bytes with a different zero
allocation branch and outlined iterator cleanup. The per-DEX probe
is only 110 versus 1,216 bytes. It represents the address bound and
index access and leaves gathering external. Both complete unequal
pairs are retained without credit. The lookup and address predicate
are external Rust declarations with verified target slots. No linked
unwind identity, complete state, response behavior or gate claim.
Next trace the in-place conversion at 0x231da00 from 0x297af47.

## Reproduce

Run at repository root with the cached locked allocator harness.
[build.sh](build.sh) uses rustc 1.95.0, checked overflow, opt-level 3,
eight rlib and five ThinLTO staticlib codegen units. [offline.log](offline.log)
records versions and both object manifest hashes. Use fresh directories.

```sh
set -eu
p=research/work-items/RE-012-info-open-orders-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i78/B work/i78/C; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i78/B/rows.sha256 work/i78/C/rows.sha256
```
