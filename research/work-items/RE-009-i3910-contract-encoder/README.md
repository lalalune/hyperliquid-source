# RE-009 #3910 · Persisted contract encoder at 0x3916360

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b4b4381b85. Which bytes reach the MessagePack writer in the
[contract store](../RE-009-i3923-abci-lthash-stores/README.md)?
This complements the [checked decoder](../RE-009-i3910-contract-decoder/README.md).

## Evidence

Addresses are ELF virtual addresses with exclusive ends. Within the
1916-byte FDE 0x3d48af0..0x3d4926c, E8 calls at 0x3d48ece and
0x3d48fed both reach 0x3916360..0x3916519. [census.json](census.json)
records both instructions and the caller hash. Storage allocation follows
this table write path and the corresponding stored-value decoder.

* The first load follows the reference in rsi. At 0x391636c..0x3916387
  the length at +80 is checked against +64. A larger length branches
  to 0x391649a with the range end diagnostic. Its 34 format bytes at
  0x44330b and bytes.rs line 392 column 9 agree. The source path and
  length differ from the target's vendored path.
* For nonempty data, 0x39163a7 calls slot zero through the pointer at
  +48 with +72 and the pointer from +56. The result length is set to
  the original length. The empty branch at 0x3916425 uses the static
  table at 0x648c7d0. Normal and unwind cleanup at 0x391648a and
  0x3916508 call slot +32. The checker follows all five ABS64 references
  of the empty table to the matching target RELATIVE entries, including
  the clone reference back to that table. All five method bodies
  (307 bytes) match after placement. Already registered, no new credit.
* The serializer byte at +10 selects the branch. Zero calls 0x4199e30
  at 0x3916450. Nonzero calls 0x4592490 then 0x41c6110 and releases
  the formatted allocation on either exit. This supports a binary
  payload or a prefixed hex string of the original bytes. It excludes
  the analyzed padding and jump table in this reconstruction.

## Implementation and comparison

[code.rs](code.rs) borrows a slice from REVM 41.0.0 original_bytes(),
keeps a named hex String alive through serialize_str, and outlines
serialize_bytes. This is an independent adapter. Neither the source
names nor the original compiler settings are established. Switching
to Alloy 1.7.3 Bytes serialization directly produces 348 vs 441 bytes
with the same flags. Both complete outputs are retained.

One new first-party comparison, zero raw-equal, one relocation-qualified.
397/441 bytes agree raw and all 393 outside twelve four-byte PC32,
PLT32 and GOTPCREL fields agree. [bodies.bin](bodies.bin) is unplaced
rustc output. [census.py](census.py) checks STT_FUNC and FDE extents,
instruction forms and symbol roles and places each field using the
listed destination plus addend -4 minus field VA. Only one indexed FDE
matches under those masks. FDE 0x1225840 agrees in CFI allowing four
trailing zero padding bytes in the object. Personality 0x5cad7b0 and
all 52 LSDA bytes at 0x2d39bc check. The comparator rejects shifts,
truncation, a flip at each of 441 placed positions and twelve redirected
fields.

## Reproduce

From the repository root, Linux x86-64, Bash, rustc 1.95.0, GNU ar and
nm 2.42, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use cached
dependencies as for the decoder. [build.sh](build.sh) copies the
table-delete manifest under work, selects bytes 1.11.1 offline and
checks the resulting lock digest before the locked build. ThinLTO,
16 codegen units, opt-level 3, inline threshold 160 and overflow checks.
Only independently authored tests execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-contract-encoder
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in b c; do
    bash "$p/build.sh" work/ser31$i
    python3 -B "$p/census.py" work/ser31$i >work/ser31$i.replay
    cmp "$p/offline.log" work/ser31$i.replay
done
```

Both clean builds reproduced [offline.log](offline.log) and passed three
tests covering empty, PUSH32 padding, valid and short delegation, hex,
and binary length transitions 255/256 and 65535/65536. These tests run
the reconstruction. Initial recording used --write, then --register
and make catalogue.

## Limits

The helper destinations are constrained by target calls and prior
registered windows. The same build emits different extents for binary
serialization (62 vs 332), hex (171 vs 387), write_str (507 vs 1270)
and the panic formatter (164 vs 421). Their unplaced outputs are
included without credit. The nonempty dynamic vtables, actual allocator
link, caller identity and component denominator remain open. No gate
change. Next compare the original-byte projection with the JSON record
framer at 0x38dc850.
