# RE-009 #3923 · Map construction from filtered 136-byte rows

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 3ab27147e46ff5f35e74be1d1c92aeed7c2ac64f.
Does the filtered branch of the [row-list callers](../RE-009-abci-row-lists/README.md)
also compact repeated keys before choosing a map representation?
This packet allocates the constructor to abci by those shared callers
and the downstream 0x5b34100 and 0x5b399f0 inventory entries.
The constructor has no proven original module. The dedup helper is
rust-alloc. Its consensus inventory lead is also explained by this
shared specialization. No exclusive ownership claim or gate change.

## Evidence

ELF virtual addresses, exclusive ends. [census.json](census.json)
contains the raw call sites, function and frame records, relocations,
child checks, original comparison results and negative probes.

| Caller | Key-list site | Filtered constructor site |
|---|---|---|
| 0x50fc360 | 0x50fc532 | 0x50fccd1 |
| 0x50fd0e0 | 0x50fd2a6 | 0x50fda41 |
| 0x50fde50 | 0x50fdff5 | 0x50fe791 |
| 0x50feba0 | untested | 0x50fecd5, 0x50fed9e |

At 0x4da8f20..0x4da9063 the constructor copies a 24-byte input and
calls 0x5b34100. That collector enters the 152-byte entry bridge
0x5b399f0 at 0x5b341b1. The bridge calls 0x4d53a50 at 0x5b39b12.
The output vector skips sorting below two rows. Lengths 2 through
20 take 0x53e9fc0. At 21 or more the indirect call via 0x64eb2b8
resolves to 0x4f3d2b0. Both paths join at 0x4da8f66.

The call at 0x4da8f6b enters 0x5b2d9c0..0x5b2dd6b. The loop at
+0x30 compares 16 bytes and four more, advancing by 0x88.
On equality the exchange at +0x7b..+0x11f moves the newer row
backward. The displaced row's cleanup advances by 0x90 per nested
record and reads allocation size and pointer at +32 and +40.
The constructor reloads length after this call. At 0x4da8f7f it
compares against 64. The unsigned lower-or-equal branch sets the
deque head to zero and calls 0x5805d70. The other arm passes a
136-byte stride iterator to 0x5161b10 and stores the high-bit tag.

## Implementation and comparison

[base.rs](base.rs) specializes the MIT [replay map](../RE-009-abci-replay-map/base.rs)
for owned rows, using stable key ordering and swapping equal neighbors
before discarding the earlier value. The 20-byte key as an address
and the inner allocation as a byte vector remain interpretations.
[run.rs](run.rs) exposes the constructor as a function pointer to
retain the return ABI. An ordinary direct caller gave 317 bytes,
omitting both return-pointer moves. A read-only projection also
lost the input copy. The callback here consumes a mutable local copy
and stands in for the unrebuilt parallel projection.

Two builds reproduce the [unplaced code](bodies.bin). Each new
STT_FUNC qualifies against just one equal-length target FDE. Neither
is raw-equal. The constructor matches 286/323 bytes raw and 279/279
outside 11 fields. The helper matches 924/939 raw and 919/919
outside five. All fields are four-byte PLT32 or GOTPCREL with
addend -4. Decoding and replaying destinations reproduces the bytes
as a placement check only. CFI and LSDA match with personality
mapping to 0x5cad7b0 where present.

Changing the cutoff to 63 fails the constructor at unchanged size.
Keeping the first value instead leaves the constructor qualified
and fails the helper at 491 bytes. One-bit changes at every byte
are rejected either by comparison or by rechecking the decoded
destination. [Probe tests](boundaries.rs) exercise both sort
thresholds, nested payloads and 65 inputs with only 64 distinct keys.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
repository analysis packages and Rust 1.95.0. The reused
[compiler recipe](../RE-009-abci-replay-map/verify.py) uses edition
2024, opt-level 3, overflow checks, eight codegen units on a four-CPU
build, an rlib with linker-plugin LTO, ThinLTO cdylib and saved objects.
The offline locked dependencies supply tikv-jemallocator. Only
independently compiled tests run. No captured executable runs.

```sh
d=research/work-items/RE-009-abci-filtered-map
rustfmt +1.95.0 --edition 2024 --check "$d"/{base,run,boundaries}.rs
rustc +1.95.0 --edition 2024 --test "$d/boundaries.rs" -o work/filtered-map-tests
work/filtered-map-tests
python3 -Bu "$d/verify.py" >work/filtered-map.log
cmp work/filtered-map.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4da8f20 --stop-address=0x4da9063 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b2d9c0 --stop-address=0x5b2dd6b artifacts/node/115/hl-node
```

On a base without these windows use `bash "$d/register.sh"` and
`make catalogue`.

## Remaining gaps

The five other records in [offline.log](offline.log) are already
registered controls. Frame padding differs at 0x5161b10 and 0x4ded5a0.
The projection is six bytes versus 786. The cleanup candidates for
0x4deb3c0, 0x51b49f0 and 0x4f2e2a0 are 239 versus 260 bytes in
this build. Allocation, panic, indirect callback, linker layout
and full ELF identity remain open. Next replace the callback with
the collector over borrowed entries and compare 0x5b34100.
