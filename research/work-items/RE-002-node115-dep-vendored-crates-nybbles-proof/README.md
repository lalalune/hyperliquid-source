# RE-002 #3929 · nybbles source and incoming calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `98827506961288d8db81c904c03a5038cb9adc07`. Scope is this packet only.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on Boat Linux AMD64. Replay from the root with the materialized ELF, work/index/node-115-fde.tsv, cached registry inputs and tool versions in offline.txt.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-nybbles-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/nybbles-replay.txt && diff -u "$p/offline.txt" work/nybbles-replay.txt
```

Runtime logs: [Static comparison stdout](offline.txt). Only public reference code is compiled. The control redirects a copy of the actual 0x1434a56 call to the valid slice panic slot and requires operand validation to reject it.

Proof of change: [Earlier bindings](../RE-002-node115-rust-nybbles-bindings/README.md) recorded outgoing operands and ambiguous per-body candidates. This replay builds all three from one locked 0.4.8 dependency, checks data beyond those previews and identifies incoming callers.

## Observations

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) lists src/nibbles.rs without a version. [Build provenance](../RE-002-build-provenance/provenance-115.json) gives offset 0x439844. This falls 29 bytes into the 60-byte source name at 0x439827. Thirteen RELATIVE pointers to it have Rust location layouts. Five reached from the three bodies agree with compiled filename suffix and line/column, allowing the build directory and corresponding string length to differ. The other eight repeat 169/26 and 1040/9 four times each. Those lines in 0.4.8 contain a byte index subtraction and truncate assertion respectively. Their enclosing callers remain unassigned.

The MIT OR Apache-2.0 registry archive nybbles 0.4.8 has Cargo checksum
`0d49ff0c0d00d4a502b39df9af3a525e1efeb14b9dabb5bb83335284c1309210`
and packaged VCS revision ff87f1cb960019484f3c7f65560da0379128e141.
Direct standalone offline resolution failed on missing codspeed-criterion-compat. The consumer manifest avoids crate dev dependencies. Cargo.lock pins the reference resolution only. Default features, rustc 1.95.0 release, ruint 1.21.1, ruint-macro 1.2.1, smallvec 1.16.6 and cfg-if 1.0.5 reproduced the bodies.

At 0x5baacc0, 0x5baad10 and 0x5baad70 the entire 76, 86 and 286 byte FDE spans agree after zeroing only 17 four-byte PC32/GOTPCREL fields with addend -4 (380 unchanged bytes). The verifier checks raw target hashes, each resolved operand and binding against the prior TSVs, and compares 216 literal bytes directly. GOT destinations include imported bcmp and the internal index panic. Runtime symbol selection, helper equivalence and linker folding remain open.

The local src/node115-db/vendor/nybbles-0.4.9 copy (VCS metadata 3ad482313ac35c95d6e48bdb6890ace801408042) places three corresponding diagnostics 69 lines later and uses shift and limb XOR at lines 711–719. The matched 0.4.8 suffix path uses same-parity slice comparison and a nibble fallback. Local alloy-trie 0.9.9 requests 0.4 and its packaged lock names 0.4.7. Neither that lock nor the local vendor directory pins the node. The comparison favors 0.4.8-compatible source. Other releases, private edits elsewhere, exact features and the original build graph remain unresolved.

## Caller boundary

The log lists caller start, exclusive end, call VA, GOT slot, callee and CFG result. The verifier cross-checks indexed spans against raw .eh_frame fields and follows direct branches and fallthrough from entry, treating calls as potentially returning. This overapproximates paths after diverging calls and omits indirect branch targets. Scanning .text for FF 15 RIP-relative calls to the three RELATIVE slots yields 10 index, 12 slice and 4 suffix sites in 9 frames, including one internal edge. This excludes register calls, tail jumps and inlining.

Three suffix sites pass RCX+112 and R12, saving EAX in R12D. The fourth at 0x4310fa5 passes a pointer loaded from RSP+1024 and the address RSP+896, saving EAX in EBP. Each rejoins an earlier block. These are static argument and result observations. Private caller types and runtime reachability remain open. All three roots already have registry entries. No additional implementation bytes or gate credit requested.
