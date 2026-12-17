# RE-002 / #3920. Equal-label reduction in 48-byte rows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The one interval is `node115-i3920-registry-collect-231ab80`. The original
RE-007 batch 1 collector at 0x2cf9fd0 calls this reduction with its direct
call displacement at offset 240. The replay checks the caller's full digest,
that call and the two decoded .eh_frame extents. Only the callee
[0x231ab80, 0x231ad72) is credited here, as rust-alloc.

## Binary observation and reconstruction

The first duplicate loop compares lengths and byte contents of the first
string. For equal labels it swaps the 48-byte rows. The second allocation's
capacity and pointer stay live in r13 and r12 across the first release at
0x231ac5a. The earlier independent 491-byte specialization reloads the
second allocation after releasing the first. The later compaction loop
moves three 16-byte pieces, swaps equal entries and drops the displaced
one. This implements keeping the last entry in a run of equal labels.

`row.rs` compiles safe Rust with `Vec::dedup_by`, a whole-row swap and an
ordered release of the key and value. A scopeguard 1.2.0 guard owns the
pair and calls the release closure when it drops. Its normal Rust ownership
also covers unwinding. The guard is an independent code generation choice.
It cannot identify an original dependency, source type or version.
An array of two strings with the same guard and ordinary array destruction
compiles identically. That ambiguity is retained and receives no extra credit.

The 498-byte compiler symbol agrees at 474 bytes before linking. The six
remaining four-byte fields are exactly the object GOTPCREL relocations.
The checker resolves bcmp from the ELF GLOB_DAT import and _rjem_sdallocx
from the digest-pinned btree clone study, with its RELATIVE slot checked
against 0x635de30. Each displacement uses the compiler addend and the
field VA. No callee operand supplies a binding. No mask, byte insertion or
padding is used. All 498 linked bytes and their SHA-256 match.

`alternatives.bin` and `linked-comparison.json` include the complete
491-byte original case (also recompiled and checked against the batch 1
archive and all six original relocation records), an intact 504-byte
whole-pair release and a 341-byte keep-first control. No byte score is
assigned to unequal lengths. The earlier report retains its original symbol.
The recompiled prior symbol has different crate metadata, with identical
code and fields. The checker also rejects each independently shifted slot
and three independent single-byte mutations.

## Offline replay

Use rustc and Cargo 1.95.0 x86_64-unknown-linux-gnu, Python with pyelftools
0.33, the two existing Cargo lockfiles, cached crates and the captured ELF.
The MIT OR Apache-2.0 scopeguard 1.2.0 archive is verified by its crates.io
SHA-256 before compiling its library source with the default use_std feature.
The allocator comes from the existing batch 2 lockfile. No executable
produced for the probe and no captured binary is run.

```sh
set -e
p=research/work-items/RE-002-node115-vec-registry-reduction-link
w=$(mktemp -d work/vec-registry.XXXXXX)
mkdir "$w/source"
git archive f2247832dbe3f97e6f46c0bc31a23b6eaca135e8 \
  src/dex-registry src/node115-date-time-display \
  src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
  research/work-items/RE-007-node115-dex-registry-identity-batch-1 \
  research/work-items/RE-007-node115-dex-registry-identity-batch-2 | tar -xf - -C "$w/source"
for root in one two
do
  python3 -B "$p/rebuild.py" "$w/$root" --source "$w/source"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional `--output` writes the four comparison files elsewhere for
a separate two-root comparison. `--prior` redirects the btree study lookup
to a second research/work-items snapshot. Neither changes the digest checks.
Only this compiled window is compared. No claim about execution, whole
collection behavior, other methods, allocator internals or a full ELF follows.
