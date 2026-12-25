# RE-001 #3906 · Foundation CString path callers · nested-foundation-057

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. Original ELF VAs. MIT probe and verifier.
Compiler evidence retains the originating Rust and RocksDB terms.

## Evidence

Change types: non-ui

Proof of change: Resolve the remaining GOTPCREL and PC32 in each of five
existing storage callers of the foundation byte-slice converter. Coordinator
can replace the following rows using the linked hex and hashes in log order.
Preserve original component and ownership. No new memberships or gate credit.

| Existing ID | Prior equal | Full equal |
| --- | ---: | ---: |
| node115-rocksdb-storage-props-1696e00 | 600 | 608 |
| node115-i3910-rocks-2455f90 | 284 | 292 |
| node115-i3910-rocks-24560c0 | 273 | 281 |
| node115-i3910-rocks-24561e0 | 284 | 292 |
| node115-rocksdb-storage-native-457d4d0 | 283 | 291 |
| Total | 1724 | 1764 |

Runtime logs: [offline.log](offline.log) includes the independent probe text
and ELF relocations, disjoint helper hashes, literal, original raw difference
offsets, decoded references and predicted complete bodies. Static analysis
only for node #115. Only the local Rust test runs.

Test results: From repository root on Linux AMD64 with rustc +1.95.0,
Python 3, pyelftools and Capstone, run

```sh
p=research/work-items/RE-001-node115-nested-foundation-057-proof
python3 "$p/verify.py" >work/057-replay.log && cmp work/057-replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Boundary and inference

The assigned cstring/Cargo.toml under src/node115-command-construction
has no dependencies. The parent manifest now selects ../node115-owned-cstring.
Both lib.rs files hash to the snapshot digest in offline.log. The parent
converted helper feeds program and argument bytes into convert. The RE-012
command packet and RE-001-node115-part-foundation-19-proof already cover
0x5c94bb0 and 0x5c94cb0. The converter and finalizer at 0x141e960 and
0x141e170 also have exact registered bodies. A focused ff15/ff25 search
for the converter slot led to the five partial RocksDB rows above.

probe.rs induces the analogous path conversion using std. Its test links
the actual assigned snapshot and compares four outcomes including invalid
UTF-8 followed by NUL. Lossy conversion expands 0xff to three bytes, so
the reported first zero moves from offset 1 to 3. The owned error retains
the suffix. This path formats NulError where command construction substitutes
a placeholder. The test is a boundary model. Its 307-byte standalone object
function supplies symbols and data only. The caller text inputs come from
RE-009-i3910-storage-relocations-wave4, including its earlier placements.

Source basis for the format is rocksdb 0.21.0 src/ffi_util.rs to_cpath,
checked against the public crate pinned by RE-009-i3910-rocksdb-crate-census
harness Cargo.lock (SHA-256 bb6f170a4041d50a0ce04b0d2e14916d6ca863ea2e422689a5b694395d299ffe).
Replay needs no download. In each original relocation list the same RSh
symbol and anonymous PC32 occur among from_utf8_lossy, NulError Display
and format_inner. Associating the anonymous label with the probe template
is an inference tested across all five bodies. The full 38-byte compiler
template has one .rodata occurrence at 0x432965. Earlier upstream binding
records include observed destinations. The verifier ignores those caller
addresses and literal bytes.

The import-link rows alone leave two possible constructor templates.
The disjoint openssl-probe-link FileAttr compiler relocation for the same
RSh symbol and its exact linked call at 0x5c78ce9 select GOT 0x64df718.
R_X86_64_RELATIVE maps it to 0x141e960. The alternate 0x64df6f8 maps to
0x141e540. Both 378-byte bodies are checked. No unique Rust symbol is
inferred from body shape alone. An initial all-local jump check failed on
FileAttr at 0x5c78d4d. Replay verifies its indirect tail against the peer
sdallocx slot separately. The five callers have 50 local branch edges
landing on instruction boundaries. FDE start and extent are cross-checked
against actual .eh_frame pcrel headers using the indexed FDE addresses.

For each zero field compute S + A - P with A = -4, concatenate compiler
spans and field values, then compare every byte without masks. Each wrong
overload and shifted template fails full equality. A one-bit corruption of
each compiler GOT field fails the zero-input guard before comparison.
No executable is modified. These results leave exception tables, runtime
effects, wider storage behavior and whole-ELF equivalence open.
