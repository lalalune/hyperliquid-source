# RE-010 · Proposal supply exclusion iterator

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`, base `1fb20f46d1b4365317b983b7b3f657273a024d3a`.
Independent MIT static analysis. Addresses below are linked ELF VAs.

The [governance handlers](../RE-010-node115-governance-handlers/README.md)
left the address iterator to the host. Does the supply calculation eliminate
a repeated address after gathering the iterator's output? **It adds each
nonzero amount it receives.** A key equality check belongs to the stored
tree's update path. The subsequent fold has no cross-source uniqueness check.

## Storage and iteration

The [instruction records](sites.tsv) link the following observations.

* At `0x2484923` the proposal wrapper passes the selected token, metadata,
  spot and staking references through slot `0x64e5bc8` to `0x3c47b60`.
  The success path copies snapshot `+0x30` at `0x2484a00`, then forwards
  it to proposal creation through `0x64e5bd0` at `0x2484bc3`.
* The token row uses stride `0x158` at `0x3c47b94`. Two serializers pair
  its `+0x100` field with the 21-byte literal `non_circulating_users`
  at `0x7b99db` (`0x3c4415b` and `0x3c4454f`). The update path
  `0x3c4ac20` addresses the same field. It compares 20-byte keys through
  the `memcmp` import, advancing to the next input on equality at
  `0x3c4ad8a`. This establishes local duplicate handling in that path.
* At `0x3c47de3` the root and following words initialize a tree cursor.
  The loop calls [the key iterator](../RE-008-node115-checked-selected-fold/README.md)
  at `0x3c48030`. It decrements a remaining count, returns a pointer to
  `node + 8 + 20 * index`, and returns zero on exhaustion.
* The next source contains two fixed 20-byte entries. The first is zero.
  The second ends in `de ad` after 18 zero bytes. The load at `0x3c47e12`
  supplies 16 zero bytes from `0x7bbfcf`. The immediate at `0x3c47e21`
  completes the second entry. At `0x3c48058..0x3c480db` the loop increments
  its index, stopping at two, with 20-byte stride.
* A separate optional entry follows. The checks at `0x3c47e69..0x3c47ed3`
  cover empty, one-key and hashed token lookup. The present entry begins
  with byte `0x32`, then eleven zeros, then the byte-swapped token word.
  The loop consumes the presence flag at `0x3c480b4`. The two fixed
  entries and this optional entry are pairwise distinct.

## What the fold consumes

All three sources join at `0x3c480f9`. The address lookup at `0x3c48128`
uses the spot state at `+0x370`. The native-token path adds the first
three staking words through `0x64e7098` at `0x3c482d4..0x3c482f5`.
Zero goes straight back to the iterator. Otherwise `0x3c48304` adds
the amount to the running sum. Carry branches to the `0xc3` error.

The count and capacity check **follows** the addition. If full, the
allocation helper receives a 32-byte element size. Both paths converge
on `0x3c47fe0`, which stores the 20-byte key and the amount at `+0x18`
of the next row, increments the count and resumes iteration. No loop over
previously emitted keys intervenes. The final subtraction at `0x3c4837e`
floors at zero. Result `+0x30` is written at `0x3c48428`.

The [Rust change](../../../src/action-dispatch/src/governance.rs) documents
the existing ordered projection and adds a private unit test. The fixture
uses synthetic iterator rows, including a repeated row as a discriminator
and a separate carry case. The existing fold passes. A comparison with
`50d3c407316bbb1541a8f7cb84cf9a4bd20c3306` fails that discriminator
because its extra set skips a row. The fixture does not assert that repeated
rows arise in any deployed state. Construction of the full state, upstream
disjointness invariants, and native collection layout in Rust remain open.

## Offline replay

From the repository root, use GNU objdump, Python 3.12 and Rust 1.95.0
with the locked dependencies cached. The [log](offline.log) records
the independent checks and the differential fixture.

```sh
p=research/work-items/RE-010-node115-proposal-exclusion-iterator
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates the whole ELF, decodes eight unwind ranges from
their recorded starts, checks 318 selected instruction boundaries and their
bytes, then checks references, data, and 18 one-bit corruption controls.
`--dump` prints a fresh instruction table. GNU spelling varies by version,
so the verifier compares the four address and byte columns. The final column
retains the Intel rendering for review. No captured code ran, no bytes were
masked, and no compiled-code equivalence, coverage increase or gate change
is claimed.
