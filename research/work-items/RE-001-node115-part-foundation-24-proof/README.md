# RE-001 #3906 foundation-24 | Rate-136 update into the #115 permutation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation. Tested parent 62418c8485ffdd7c8a6c9a5378e2dde96647c981 plus this packet and the Rust files hashed
in offline.log. Independent MIT implementation in src/node115-sponge-permutation.
The no_std lib previously exposed only permute. Cargo.lock has no external
dependencies. The input-only driver and adversarial tests remain permutation
clients. tests/node115.rs extends the sealed vector comparison to update.

## Reproduce

From the repository root with the authenticated ELF and installed toolchain run

```sh
P=research/work-items/RE-001-node115-part-foundation-24-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
```

The log records tool versions, hashes, disassembly and exact readelf and Cargo
commands. Only local Rust executes. Cargo uses work/24build. The verifier
reads .eh_frame and ELF relocations and linearly decodes three complete
ranges, checking direct branch destinations and conditional fallthroughs.
This does not establish reachability of every instruction.

## Evidence

- Change types: non-ui
- Test results: offline.log records seven passing tests including three new
  update tests. The package-wide fmt check reports existing formatting in
  untouched tests/adversarial.rs. Changed Rust files pass rustfmt separately.
- Proof of change: the rate-136 caller now has an independent Rust update path
  covering exact fills, partial tails and reentry after squeezing.
- Runtime logs: offline.log includes the corrupt branch control and Rust run.
- UI video: N/A
- Benchmarks: N/A
- On-device testing: N/A

Observed VAs are .text file offsets plus 0x1000. The empty seed catalogue
supplies no boundaries. The actual FDEs agree with work/index/node-115-fde.tsv.
At 0x4e36bd9 the caller stores 136 at state+0xd0 and word 1 at +0xd8.
0x4e36bf7 calls through 0x64e0148 to 0x5cda910. Both 0x5cda937 and
0x5cda9d3 resolve through 0x64ecb70 to 0x5cda380 (354 instructions).
The 269-instruction update body branches on byte +0xd9. Nonzero clears
the byte, calls before length comparison and resets +0xc8. Otherwise
rate minus cursor branches on borrow to 0x5cdad2d. The call there resolves
to 0x1681e40, whose behavior is unverified. Unsigned length >= remaining
at 0x5cda974 selects the block path. Even zero remaining branches from
0x5cdaa2a to the permutation call setup. After each block the loop advances
by r13 and exits to tail handling only on unsigned below. Both paths XOR
in 32/4/1-byte groups. The tail stores cursor plus remainder at 0x5cdacb4.

## Interpretation and limits

Cursor names are inferred from these transitions and prior RE-017 and RE-002
mapping. Only the zero mode is demonstrated at the selected upstream call.
The numeric API models the nonzero edge as Squeezing, discards its old cursor,
and returns the new absorbing offset. None on offset >136 is an explicit
safe substitute for the checked failure edge. Offset 136 is a synthetic
boundary. No native ABI, panic semantics or general rate claim.

Each of 262 RE-009 frozen native input states is XOR-masked over its first
136 bytes. Feeding that mask at every split 0 through 135 checks all 200
intermediate bytes and then all 200 frozen output bytes and cursor zero
(35,632 cases). Empty reentry, empty exact cursor and one-byte reentry
use the same frozen outputs. The 273-byte loop test separately checks
composition with the existing Rust permutation. Changing the actual branch
byte 73 to 77 in memory removes equality and fails the decoded predicate.
The caller comparison is static plus composed fixtures, with no execution
of captured code. No new compiler-byte comparison, masks, two-build identity,
digest or gate credit. Both helper and update already have RE-002 linked
windows. No additional registration proposed. Next check the squeeze
writer of +0xd9 and its cursor across partial reads.

## Preserved input for earlier replays

The original [src/node115-sponge-permutation/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
4 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.

## Preserved input for earlier replays

The original [src/node115-sponge-permutation/README.md](README.md-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
