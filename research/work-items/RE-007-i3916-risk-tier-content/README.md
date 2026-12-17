# RE-007 #3916 · Raw margin tier Content serializers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `da5831822a`. This packet tests the two risk bracket leads
beside the owned MessagePack writer at 0x2897b00. All addresses are ELF VAs.

## Observations

| Complete .text FDE | Call site | Error type in rebuild | Raw equal | Equal outside RELA |
| --- | --- | --- | --- | --- |
| 0x2897830..0x28979b2 | 0x2509d81 | serde_json | 327/386 | 326/326 |
| 0x2897d20..0x2897ec3 | 0x250d642 | rmp-serde | 360/419 | 359/359 |

Both allocate 160 bytes and construct two 80-byte entries. Three direct
references identify RawMarginTier, lowerBound and maxLeverage. The lower
field writers at 0x25111f0 and 0x2514c00 load a qword and use the name
Unvalidated at 0x5f174d. The second writers at 0x250f8a0 and 0x25149e0
read a byte at tier offset eight and wrap it first in MaxLeverage
(0x601f3a), then Unvalidated. The wrapper names are observable in Content
even though the MessagePack wire format only carries the integers.

## Rebuild and verification

The independently authored type in src/main.rs models the observed nested
newtypes. The tagged enum and field combinations exercise serde's Content
path and are compilation fixtures. Their names and the original source
module are unknown. Risk attribution follows the RE-001 bracket leads, the
margin field pair and the existing risk RawMarginTier visitor. The two
error types are inferred from the matching instances.

The initial plain integer model yielded a 419-byte candidate with the wrong
field calls. The wrapped model needed an LLVM inline threshold of 175 to keep
both field serializers out of line in this build. This is a reproduction
setting. The original compiler flags remain unknown. Cargo.lock pins the local serde,
serde_json and rmp-serde sources. The release build uses the existing
node115-risk-margin-table-serde jemalloc ABI shim and stops at saved objects
with a no-op linker. Tests use the system allocator.

Each row has 15 zero-filled RELA fields of four bytes with addend -4.
The verifier checks every PLT32 call, GOTPCREL slot and PC32 literal.
The unwind stub resolves to the _Unwind_Resume JUMP_SLOT. Both cleanup
names resolve to the same section in the same object. The verifier also
checks all 192 bytes of the shared cleanup against 0x2933c50, including
its six relocation bindings, without assigning it first-party credit.
The other dependencies are checked at their entry points or through
their GOT slots. Their full implementations, LSDA, CFI and global symbol
placement remain open.

## Replay

From this directory on Linux x86-64, run the following commands. The log
records the offline build options, tool versions, raw bytes and mutations.

```sh
python3 verify.py
cargo +1.95.0 test --offline --locked
sha256sum -c MANIFEST.sha256
```

No captured executable ran. No gate change. The next question is whether
the remaining snapshot margin-table writer reproduces the observed drop
order for the description and tier buffer.
