# RE-012 #3927 · Startup pair projection on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8d937f7e7fdb51b859b17a612e625be1f04f3457. Changes confined to this packet and a projection
subcrate depending only on node115-startup-admission. The parent library
offers only encounter order, retaining duplicates. Its existing API keeps
that contract. The new collected API models the intermediate vector before
the second set builder. No filesystem or captured program runs.

## Observed in static.log

ELF VAs. The verifier reads eight .eh_frame initial locations and extents,
decodes each whole range, checks internal direct jump boundaries and selected
instructions. The common 0x15b5b00 collector calls 0x1539ce0 then 0x14994f0.
There, different lengths at 0x1499764, nonzero bcmp at 0x1499786 or unequal
flag bytes at 0x1499790 branch away from the equal-row discard loop. Equality
reaches a conditional release and returns to 0x1499690.

Calls at 0x15b5902 and 0x15b5a22 lead to the two 832-byte producers.
Both read via 0x153b6d0. At +0x68 and +0x1d0 the first tests bit zero
and the second compares to one, each jumping on inequality. Empty output
has zero capacity and length. First retention requests 96 bytes and stores
three words, capacity four and length one. Subsequent retentions compare
length to capacity before storing at 24 * length. Equality calls 0x14cac50
with additional count one, alignment eight and width 24. The unsigned
maxima select max(length+1, twice capacity, 4) for this width on ordinary
success. The verifier independently flips three short JNEs to JE in memory
after authentication and requires rejection at each changed instruction.

## Interpretation and evidence

Use the pair-set and traversal interpretation of
[RE-009 checkpoint listing](../RE-009-node115-checkpoint-listing/README.md)
and the mapper provenance of
[RE-012 directory admission](../RE-012-node115-startup-directory-admission/README.md).
The repeated path with opposite metadata flags is the important distinction
from collapsing by path first. The pair set retains both. Repeated false
flags from metadata failure and a file collapse together. On the same input
the legacy directory view yields 2,2,10 and the new view yields 10,2.
The direct projection test uses 40 owned rows per case with 0,1,4,5,8,9,17
retained in each view. It checks capacities 0,4,4,8,8,16,32 and original
string buffer addresses and capacities, challenging clones or reservation
based on total input. Capacity observations depend on the pinned standard
library. No claim about which allocation wins among identical pairs.

Prior RE-009 builds reported 864/974 versus 832 bytes. Exploratory rustc
1.95.0 -O -C overflow-checks=y --crate-type lib --emit=obj probes of
set-to-set filter/map/collect and IntoIter-to-Vec gave 1244 and 1014 bytes
respectively for the enclosing functions. Different boundaries, no match
claimed. Neither lead is registerable from this work. No masks, compiler
identity, native allocator or unwind equivalence, general tree proof,
downstream selection, runtime differential or gate credit. Next isolate
the two vector specializations under the target allocator and call boundaries.

## Replay from repository root

```sh
p=research/work-items/RE-012-node115-part-node-runtime-12-proof
s=src/node115-startup-admission
make doctor
make verify
python3 "$p/verify.py" | diff -u "$p/static.log" -
for s in "$s" "$s/projection"; do
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$s/Cargo.toml"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See rust.log for the before/after and offline test output. The missing
imports were captured with the two new tests before adding the APIs at
c162a4ab1ecaa092dd566348d236dfde4fc0c585. Only the independent Rust ran.

The initial in-place API experiment failed make verify with a digest mismatch
for src/node115-startup-admission/src/lib.rs. RE-012-node115-startup-directory-admission
pins all parent files. Restored them unchanged and moved the implementation
and tests into projection/ using the parent's Entry, Metadata and View.
The parent exposes no individual mapper, so the subcrate applies the established
mode and UTF-8 rules directly. Consumers must opt into this separate crate.
