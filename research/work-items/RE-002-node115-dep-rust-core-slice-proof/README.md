# RE-002 #3929 · Rust core slice diagnostics in node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Foundation dependency rust-core.
Question: which checks feed the slice diagnostic in three TCP paths and a
mixed fork/vendor body? All evidence here is static. New code is MIT.

## Observations

RE-002-build-provenance records the same rustc revision as the installed
1.95.0 toolchain (59807616e1fa2540724bfbac14d7976d7e4a3860). The verifier checks
the ELF compiler comment, installed rust-src core/src/slice/index.rs hash
(lines 38 onward give argument order), and published x86_64-unknown-linux-gnu
libcore object hash. Rust distribution inputs are MIT/Apache-2.0.
This is an rlib replay, without rebuilding the sysroot. The catalogue already
credits node115-std-16817e0. Starting from the object gives 164/200 equal bytes.
Three unique whole format objects in .rodata supply PC32 addresses. Six
GOTPCREL fields use fixed Display and panic_fmt slot assignments checked
against R_X86_64_RELATIVE addends. Applying S+A-P gives 200/200, no masks.
Those two downstream function identities are assumed from prior sysroot work,
only their addresses are checked here. No evidence of a changed core body
in this window. Exact local source tree, flags and Cargo lock remain unknown.

The empty seed catalogue supplies no names. Starting with the FDE index,
verify.py reads the actual .eh_frame ranges, decodes from each start and
checks selected branch sequences, RIP-relative Location pointers and calls.
All five use GOT 0x64df570 with RELATIVE addend 0x16817e0. Locations use
the relocated path pointer, byte length and two u32 coordinates.
The log records VA, FDE and per-call details.

* At 0x2b799f6, 0x2cb0d20 and 0x5ab56fa the same unsigned minimum of
  RAX and 0x3d0900 is stored before adding RDI. RSI starts at all ones
  and receives the sum on no carry (two cmovae instructions). JA on
  RSI > RDX branches to the Location load and call. Fallthrough subtracts
  RDI from RSI and adds the data pointer to RDI. Three different Location
  records agree on net_utils/src/tcp/read.rs line 51 column 47.
* In FDE 0x2cdbb90 the nonempty forward interval from bytes +0x32 and
  +0x33 checks end >= 19. At 0x2cdbc68 the arguments are start, end, 18.
  Equal endpoints bypass this check and reversed endpoints branch elsewhere.
  At 0x2cdbc50 a separate R8 > RDX edge passes R8, RDX, RDX.
  The locations independently agree with the hyper-fork and bytes paths in
  RE-002-node115-vendor-inventory. They do not identify a fork revision.

## Inference and limits

Under the published helper ABI the TCP blocks form a capped, saturating
slice end. A start beyond length wins diagnostic priority, otherwise the
failed TCP comparison selects the end message. The bytes edge selects
the start message. The fork edge can select either depending on start.
The Rust model covers only TCP arithmetic and diagnostic selection.
MAX length is a register-level boundary case. No allocation or reachability
claim follows. Linear decoding and local CFG checks do not prove full caller
semantics, ownership or all inbound references. No new registerable function
or gate credit. The four caller FDEs remain outside this body comparison.

## Evidence

- Change types: non-ui
- Test results: On Boat Linux AMD64, baseline `make doctor` and `make verify`
  passed (9,658 manifests). Run
  `sh research/work-items/RE-002-node115-dep-rust-core-slice-proof/check.sh`
  from the root with GNU ar, Python, the logged library versions and Rust
  1.95.0 with rust-src. It compares offline.txt, omitting Rust test timing,
  and checks MANIFEST.sha256. Only the independent Rust tests execute.
- Proof of change: offline.txt records the nine fixups, five edges and
  rejection of a modified call operand pointing to the valid
  len_mismatch_fail slot. Eight Rust boundary cases include carry,
  equality, diagnostic priority and the 4,000,000 cap.
