# RE-009 #3923 · Account replacement and shared LtHash calls

ABCI, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e8398345f8 with this lane's [slot update](../RE-009-i3923-abci-lthash-update/).
This extends the [account read tag evidence](../RE-011-node115-state-read-callers/)
through the update and connects five callers from one Rust link to the
[checkpoint encoders](../RE-009-node115-checkpoint-hash-batches/) and
[XOF](../RE-002-node115-dep-vendored-crates-blake3-proof/).

## Reproduce

From repository root on Linux AMD64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, rustc and Cargo 1.95.0. The eight registry archives in
[Cargo.lock](Cargo.lock) must be cached. Their versions and checksums
follow the RE-002 sv1 lock. The manifest is for the comparison only.
[chain.py](chain.py) stages the manifest and generates linked.rs under
work/ from the [deletion probe](../RE-009-i3923-abci-lthash-erase/probe.rs),
its allocator, the slot update counter, this packet's three Rust files
and the existing MIT expansion function. Cargo builds the locked BLAKE3
1.7.0 dependency offline. The exact rustc command with ThinLTO, saved
objects and unresolved external DB and allocator calls is in [chain.log](chain.log).
Neither executable is run.

```sh
c=research/work-items/RE-009-i3923-abci-lthash-entry-link
python3 -B "$c/chain.py" >work/chain.log
diff -u "$c/chain.log" work/chain.log
(cd "$c" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c28d80 --stop-address=0x3c29085 artifacts/node/115/hl-node
python3 -B -m unittest tests.test_lthash_homomorphic_and_hardfork_115
```

Initial recording added `--register`. The only new window is 773 bytes
in fp-abci, following the allocation of the matching removal and slot
replacement paths. No helper or twin credit.

## Observed in the ELF

* Calls at 0x38c2cfb and 0x434d652 reach the FDE [0x3c28d80,0x3c29085).
  The read at 0x3c28dc1 calls 0x3d48970 with the table at +32 and
  a copy of the 20-byte key. Zero skips subtraction. Tag two enters
  cleanup, with a dynamic call through [rax] at 0x3c2907e for one
  variant and slot 0x64df4a0 for sized deallocation. Both rejoin addition.
* The remaining path copies 72 bytes. The comparison at 0x3c28e4f
  checks the last eight first. Two pairs of vector comparisons cover
  the first and second 32-byte spans. Full equality jumps to the
  epilogue at 0x3c29067, bypassing both mixes and the write.
* On change the calls at 0x3c28ebc/0x3c28eff encode and expand the old
  row. The subtraction loop at 0x3c28f10 reverses each 16-bit lane
  before and after wrapping subtraction. Addition at 0x3c28fe0 follows
  calls at 0x3c28f86/0x3c28fd0. The update saturates the counters at
  +0x8f8 and +0x900, including two selects at 0x3c28faf and 0x3c28fba.
  The final call at 0x3c29062 reaches 0x3d49a60.

## Implementation and controls

[change.rs](change.rs) interprets the equality order as nonce, balance,
code hash. [account.rs](account.rs) writes address, big-endian balance,
big-endian nonce and unchanged hash, 92 bytes. [entry.rs](entry.rs)
writes address, big-endian slot and big-endian value, 84 bytes.
The names and error types are inferred. The read, store and dynamic
cleanup remain ABI models.

Two fresh builds agree on [body.bin](body.bin) and [result.json](result.json).
The update has 751/773 raw equal and 745/745 outside six PLT32 and one
GOTPCREL displacements with addends -4. The CIE and CFI agree excluding
FDE framing, CIE displacement, initial PC and trailing zero padding.
No LSDA. Nine instruction mutations and both wrong lengths fail. Seven
field edits pass masking but break destination checks. Passing the new
row inline instead of binding it to a local yields 773 bytes but shifts
the last encoder and expansion fields to +0x202/+0x249 from +0x207/+0x251.

All 15 STT_FUNC bodies match decoded FDEs outside four-byte compiler
relocations. The log lists raw and unmasked counts separately. The
linked symbols agree with the objects outside the same fields. The
23 checked edges include seven uses each of the encoders and 0x36c6100,
five encoder helper calls including cleanup and four BLAKE3 calls.
Three of the latter resolve via RELATIVE addends in the linked probe.
Each displacement mutation fails. The two IV references at 0x457ae0 and
0x457af0 match the compiled literal and its suffix. A preliminary build
using arrayvec 0.7.9 gave 374 bytes for expansion instead of 398.
The 0.7.8 build retains the cleanup at +0x15a. This does not uniquely
identify the original dependency versions.

Other calls, vtables, DB behavior, final placement, unwind coverage for
the other bodies and whole-component identity remain open. No gate change.
Next test the bytecode replacement at 0x3c28a90 with its Arc cleanup.
