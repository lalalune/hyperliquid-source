# RE-007 #3920 · Three DEX action dispatchers into the #115 user map

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `3ec973d625a1aced38545d4d46000651ed099323`. Non-UI static evidence only.
This packet adds verify.py, its offline.log, this README and MANIFEST.sha256.
No shared edits, registration, new matched bytes or gate credit.

## Finding

Which action word, key and payload reach each user-map operation?
The [switch](../RE-007-i3916-dex-user-switch/) and
[flag writers](../RE-001-i3920-dexreg-user-flags/) already list inbound calls.
The latter lists displacement addresses for both flag calls. The actual FF 15
instruction starts are two bytes earlier. The new evidence binds the input
through row selection, discriminant decoding and the three argument setups to
the distinct writes, including the reversed flag order. The three 4040-byte
callers were absent from the tested byte catalogue windows. They are
inlined-location leads in RE-001-node115-function-owners/dex-registry-inventory.tsv.
The seed catalogue has no inferred addresses.

| Caller FDE start | Registry from incoming RSI | MIN+0 switch | MIN+1 byte 1 | MIN+2 byte 0 |
|---|---|---|---|---|
| 0x2c4d2f0 | +0x7c0 | 0x2c4d884 | 0x2c4d853 | 0x2c4d822 |
| 0x55b8420 | +0x7c0 | 0x55b89b4 | 0x55b8983 | 0x55b8952 |
| 0x55b93f0 | +0x1330 | 0x55b9984 | 0x55b9953 | 0x55b9922 |

## Observations

* MIN is the bit pattern 0x8000000000000000. The checked path takes the
  entry byte != 3 branch, requires tag 0x1a2 after slot 0x64e6a68,
  excludes row[+0x378] == MIN and row[+0x408] == MIN+1, then excludes
  action word MIN+7. We follow row[+0x70] == 0 through +0x427 to +0x487.
  This is a specific CFG path. Other predecessors of the join are outside the claim.
* Incoming R8 is saved in R15. At +0x20d the caller copies 16+4 bytes
  from R15+0x58 into stack +0x130. The join copies the first 16 bytes of
  R15's input to stack +0x150. XOR with MIN and CMOVS select the low 63
  bits for negative words and 5 otherwise. Zero branches to +0x56b, one
  to +0x53a, two falls through to +0x509. Other values branch to +0x5fd.
* RSI still holds the qword from the lookup row +0x50. Each arm calls
  0x446b3f0 via 0x64e6ad8 with the saved registry and that index. Its
  in-bounds path computes [registry+8] + 0x510 * index. Each arm passes
  this result in RSI, the saved key address in RDX, the byte from input
  +8 via BL into ECX and stack +0x10 in RDI. At +0x59a tag 0x1a2
  yields byte 0x0e at the incoming output pointer.
* RELATIVE entries bind the three slots to 0x448cd50, 0x448d3b0 and
  0x448d1f0 respectively. The switch has two direct calls to 0x455ada0
  and calls 0x3cd1190 and 0x3f16e60. Both writers call that same ring
  search and store BPL at value+1 or value+0. See offline.log for hashes,
  fresh object hex, exact raw difference offsets and all six relocations.

## Source comparison and limits

The verifier stages the existing MIT writer main.rs under the user-switch
workspace in work/, changing its node115_base import to base. It copies the
assigned child unchanged, keeps the parent lock and vendor inputs, adjusts
relative paths and uses the writers' four release CGUs. This tests a real
get_mut specialization using the child. No production Cargo dependency
is inferred from the experiment. A preliminary standalone rustc -O library
build without the allocator or main left get_mut out of line (142/143 B),
missing both 444 B extents. The ThinLTO build matches 434/444 raw per writer
and 432/432 excluding only four bytes per actual RELA. No target operands
are inserted. The source relocation names bind the VecDeque search to
L1Map::get_mut. The verifier checks the memcmp GLOB_DAT import and the
direct search and drop destinations. Helper implementations, unwind
equivalence and full caller reconstruction remain open.

Names, boolean semantics and Option<Flags> are interpretations from the
linked sources. The selector values are internal memory encodings. No wire
tags, business names for the flags, runtime reachability or permission
semantics are claimed. The caller bodies are candidates for further
reconstruction only. No new whole window is ready to register.

## Offline replay

From repository root with the #115 FDE index, Python 3.12, Capstone 5.0.7,
pyelftools and Linux x86-64 Rust 1.95.0. The verifier runs
`cargo +1.95.0 build -j2 --release --offline --locked` with saved objects
and v0 symbols. It reads FDE fields from .eh_frame, checks contiguous
instruction decoding and verifies every instruction on the selected path
through the success jump. It independently flips the key displacement,
value displacement, selector comparison and first-writer slot displacement
in each caller copy and requires rejection after decoding.

```sh
set -eu
P=research/work-items/RE-007-node115-later24-child-dex-registry-003-proof
python3 "$P/verify.py" > work/l24-replay.log
cmp "$P/offline.log" work/l24-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Baseline make doctor passed. The first make verify hit the shell timeout
during packet checks. The extended retry passed (39 imports, 17404
manifests and 138007 entries). Full integration suite deferred to reviewer.
