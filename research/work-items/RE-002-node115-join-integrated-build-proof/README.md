# RE-002 #3929 · First-poll replica admission in node #115

Linux AMD64, ELF virtual addresses, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Independent MIT Rust.

## Integration gap

The [earlier fixture](../RE-017-node115-starting-height-fixture/README.md)
takes a mode and height supplied by its caller. Where does the parent poll
supply them, and when is the reader reached? The locked hl-node graph already
builds node115-db, which re-exports latest_end_height. GNU nm 2.42 found no
definition of that selector by name in the dev executable. The packet links
the actual database rlib emitted by that build into startup.rs. The adapter
now reaches the selector from a synthetic parent prefix, including the
outer dispatch that a standalone mode check misses. See [offline.log](offline.log)
for symbol checks and raw cases. Symbol absence alone cannot exclude inlining.

## Observations

The verifier reads three FDEs using their shared zPLR CIE, decodes their full
ranges and checks selected normal edges and operands. No normalization.
P is the object passed in RSI to 0x2af0660. C is the child object.

* P+0x21 selects entry zero via 0x6042a8. At 0x2af06d9 P[0] equal
  to 2 falls through toward the separate 0x2af45f0 poll. The other edge
  reaches 0x2af07eb. This agrees with the [mode-2 exclusion](../RE-012-node115-nonvalidator-mode2-startup-route/README.md).
* The qwords P+1 and P+8 overlap by one byte. Stores to stack+0x2d7
  then +0x2d0 put the same P[8] at the overlap. Reloads to P+0x29 and
  P+0x30 preserve that byte again. P[0] goes to P+0x28. Thus the vector
  at P+0x28 preserves P[0..16] through stack+0x5a0 to stack+0x5f0.
  Stack+0x611 sets child state zero. The 0x1158-byte memcpy at 0x2af0a38
  uses GLOB_DAT slot 0x64df508. P+0x568 receives C and its address
  passes in RSI at 0x2af0a5f.
* 0x2b41b70 dereferences RSI. C+0x21 selects table 0x60499c entry zero.
  C[0] low bit clear takes 0x2b41d2a. The qword from C+8 goes to C+0x38.
  Only C[1] equal to 1 calls slot 0x64e7720, RELATIVE to 0x595b1a0.
  Thus the probe byte is independent of the outer route. No CLI flag
  identity is assumed for either byte.
* The [selector](../RE-012-node115-startup-end-height/README.md) returns
  R15 and R14 in RAX and RDX. Tag 1 takes indirect cleanup and rejoins
  0x2b41ecf on return. Otherwise JB at 0x2b41ebb compares the saved
  qword against RDX unsigned. The below edge pairs the saved pointer
  and stack+0x30 with the format at 0x436a4e and reaches a diagnostic
  call followed by UD2. The non-below case checks a global before
  continuation. The replay follows the zero-global arm.

## Inferences and limits

Requested and last-applied heights are names inferred from that diagnostic.
The synthetic directory replaces the native path provider. The adapter
projects decisions, leaving cleanup, panic, allocation, refcounts, logging,
other polls and resume behavior outside scope. It assumes successful setup,
ordinary ABI register preservation and no aliasing writes to saved inputs.
The verifier checks selected instructions and paths, without proving every
intervening memory effect or revalidating the entire filesystem reader.
The raw prefix is a fixture, never transmuted to a Rust future. Short and
resumed inputs are rejected by the adapter as outside its contract.
No target execution, Rust ABI identity, byte match, registerable body or
gate change. Production wiring in src/hl-node remains open.

## Evidence

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0, run the following.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-join-integrated-build-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay builds hl-node offline with two jobs and its existing lock
(385 local packages at the tested base, unused zerocopy patch warning).
It selects the database rlib from Cargo JSON and invokes rustc with
`--edition=2024 -L dependency=<deps> --extern node115_db=<rlib>`.
Only the independent fixture driver runs. Two in-memory code mutations
shift the height load and change JB to JL. Both fail after decoding.
Ten cases cover the 2^63 boundary, maximum u64, bypasses, invalid frame
inputs and a malformed filename. The last case preserves probe failure
as a separate continuation outcome. No full suite or release build claimed.
