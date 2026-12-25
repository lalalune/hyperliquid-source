# RE-009 #11359 · ABCI restart field identifiers after a skipped pair

Storage / abci, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 615f3c5ce7a31776290a99c5d1815e36437d0f7b. ELF VAs.

## Evidence

marker-continuation exercised numeric keys. map-presence modeled named
duplicates as tokens. Here we follow seven wire encodings of the name
through the caller, including the binary branch at 0x1b455d3.

* Fixed strings and the three wide string forms reach 0x1b4541f. The
  binary forms c4–c6 bypass UTF-8. Both paths subtract length before
  committing payload movement. A short payload goes to 0x1b45fbf with
  tag 1 and word 0x2500000003, leaving partial contents available. Short
  wide counts instead exhaust input at 0x1b45f5d and also give tag 1.
* The string call at 0x1b45449 resolves through RELATIVE slot 0x64dfca8
  to 0x16815e0, the UTF-8 helper matched in ignored-blobs. Discriminator
  1 compares the original eight bytes individually, exactly like the
  binary path at 0x1b455f4. Other results use returned length and a
  single word compare with the immediate at 0x1b454db. Thus complete
  malformed text falls back to bytes and cannot equal this ASCII name.
* Every mismatch jumps to 0x1b451d7 for 0x19ccaf0. All three matches
  reach 0x1b454ee. A present child selects duplicate at 0x1b46138
  before any second value read. Absence reaches call 0x1b45512.

## Reproduce

Repository root, Linux x86-64, make fde-index populated. Python 3.12.3,
Capstone 5.0.7, GNU binutils 2.42, rustc and Cargo 1.95.0. Uses
marker-continuation/replay.py for ELF decoding and the ignored-scalars
Cargo.lock offline. Only the new probe and its dependencies run.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/exchange-identifiers
for suffix in a b; do
  bash "$p/run.sh" "$suffix" >work/identifiers.log
  cmp "$p/offline.log" work/identifiers.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

keys.rs independently implements a Serde field visitor with a u8 child
stand-in. T and B record text and byte callbacks, C and S child and skip
attempts. The trace is followed by tag and unread positive integers in
hex. After reserved c1 the probe first re-reads the following identifier
and reports T or B. This observes position only. No production retry
is inferred. Python derives the expected name from the target immediate
and checks both sets of byte comparisons and mismatch branches.

Both rustc --edition 2021 -O builds produced identical logs. The entire
26-byte compiled predicate is printed. Its eight immediate bytes match
all three target representations. No aligned function identity or masks.
28,756/28,756 distinct fixtures passed including every single-byte change
at each of eight positions for seven encodings, valid non-ASCII, empty,
short and long names, every key truncation, maximal declared lengths,
all 49 ordered duplicate pairs and skip failure before a recognized key.
offline.log includes input and result hashes and samples. Full generated
traces are in each work/i11359-identifiers*/cases.log.

## Limits

No registration or gate. No captured execution, allocation or unwind
claim, native Exchange decode, certificate verification or recorded-root
comparison. Next trace non-scalar keys and whether their rejected values
are read before the field error.
