# RE-005 #3907 · node #115 deque length and element calls

Linux x86-64, tested base b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e.
Static artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Non-UI evidence only. MIT verifier. Existing Rust harness and upstream
bincode 2.0.1 retain their licenses. No captured code runs.

## Coordinator candidate

Upgrade node115-re008-vecdeque-item24-vec-encode-58272e0 in place
(node-runtime, vendored-crates). FDE [0x58272e0,0x58273f8) goes from
274 to 280 raw bytes equal with zero masks. The original 272 non-relocation
bytes already matched. No new membership or gate change.
The [prior packet](../RE-008-node115-vecdeque-entry-size-encode/README.md)
decoded destinations. This packet reproduces both fields through a GNU
link of a fresh Rust ET_REL section using disjoint peer placements.
The linked hex in offline.log is the candidate.

## Observations

The assigned scalar/lib.rs under src/node115-octet-record-encoder is a
standalone library. Its parent imports ../node115-varint-buffer-writer,
whose src/lib.rs matches that child exactly. The verifier checks this and
builds the child directly for three existing boundary/append tests with
an extern alias. The parent calls write_u64 per word. Its target counterpart
0x59681d0 calls 0x5822910 eight times. All four supplied FDEs already
have raw-equal registrations.

In response writer 0x5aaa810, first word 4 selects fallthrough at
0x5aaa83f. After successful tag output, subtracting the word at +8 from
zero takes JNO at 0x5aaa867 except for the signed minimum bit pattern.
That arm passes base+8 to the call at 0x5aaa95f, independently placing
the deque. Its length comes from deque+24 (response+32), passed in RDX
to the scalar with RSI = encoder+16 before the empty check. The scalar
failure edge bypasses both ring segments. The loop calls the element
at 0x58273a7 with the original encoder and advances 24 bytes on success.
The element loads +8 into RDX and calls the same scalar at 0x5aaa6a6.

## Inference and limits

Registered response and (NodeIp, PeerInfo) element identities support
mapping the harness Item24 role to the latter writer. Labels include a
prior caller attribution. The disjoint peer FDEs, hashes, scalar edges
and incoming call are checked independently of the two outgoing operands.
The verifier selects the raw-equal CGU 2 VecWriter and tuple writer by
role before comparing the caller. It reuses the existing fork layout and
inline patches with three codegen units. Item24 is a layout probe. Its
three-u64 body differs from the real element and is excluded. Neither
child ABI nor probe helper bodies receive identity credit.

The verifier parses .eh_frame and walks direct CFG edges for the deque,
scalar, element and eight-word writer. Only the selected response path
is checked. An initial direct-only walk encountered the separate indirect
jump at 0x5aaa8eb. Linking the whole object left unrelated hidden symbols
unresolved. Direct section extraction lost the external scalar symbol.
The replay uses ld -r to retain two sections and objcopy --strip-unneeded
before final ld. Both R_X86_64_PLT32 fields keep addend -4. No operand
is patched. Wrong SizeWriter and shifted element links differ. A mutated
short JNE into an instruction interior fails CFG validation independently
of SHA. No unwind byte, whole-module or runtime equivalence claim.

## Replay from root

make doctor and make verify passed before the packet. Only pinned inputs
were fetched for the existing harness. Use rustc 1.95.0, GNU binutils 2.42,
Capstone 5.0.7 and pyelftools 0.32. The first command fills the cache.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-vecdeque-entry-size-encode/harness/fetch/Cargo.toml
p=research/work-items/RE-005-node115-nested-serialization-059-proof
python3 -B "$p/verify.py" >work/replay059 2>work/err059
cmp "$p/offline.log" work/replay059
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier sets Cargo offline and two jobs and runs cargo +1.95.0 rustc
-p vdq --offline --locked --release -j2 -- -Csave-temps under work/.
offline.log preserves stdout including object bytes, symbols, linked bytes,
differences, peer hashes, tests and negative controls. Cargo reports existing
profile, unused prefix and lifetime warnings.
