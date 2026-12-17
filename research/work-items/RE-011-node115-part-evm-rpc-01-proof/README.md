# RE-011 #3922 | Forwarded transaction hex, worker part-evm-rpc-01

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `1ea8993f74015a72e62f4db038bac89fd5754044`.
The packet adds one proposed dependency window for evm-rpc. No registry or gate changes.

## Evidence

- Change types: non-ui
- Test results: On Linux AMD64, make doctor and make verify passed on the base. The offline crate suite passed 95 tests (tests.log). The clean packet build and replay agreed (offline.log). Git HEAD after committing identifies the packet revision.
- Proof of change: The prior RE-011-evm-raw-forward-115 packet located the encoder. This comparison independently emits its 387-byte compiler body and checks both call edges. The existing RE-002 hashbrown wave20 helper window receives no additional credit.
- Runtime logs: offline.log retains actual target disassembly, compiler object bytes, comparison, controls and synthetic Rust results. tests.log retains suite summaries. Only the two source-built comparison programs and ordinary builds/tests run locally. No target execution.

## Reproduce from repository root

Use rustc and Cargo 1.95.0, Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7.
Use an empty work/part-evm-rpc-01 for a fresh build. The fetch is needed only
to populate an empty Cargo cache with locked public dependencies.

```sh
p=research/work-items/RE-011-node115-part-evm-rpc-01-proof
export CARGO_HOME="$PWD/work/cargo"
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 "$p/verify.py" >work/replay.log
diff -u "$p/offline.log" work/replay.log
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/evm-rpc/Cargo.toml --target-dir work/part-evm-rpc-01/rpc
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds the locked public const-hex 1.14.0 and tikv-jemallocator
0.6.0 probe with release ThinLTO, overflow checks, 16 codegen units and
`-Csave-temps`. The initial single-unit no-inline wrapper produced 382 bytes
with different allocation failure block placement. It failed the extent check.
The retained two-slice probe lets rustc emit encode_inner separately.
No compiler bytes are patched.

## Observations at linked ELF VAs

The forward poll FDE contains a call at 0x1748797 to 0x14500d0. FDE
0x103f070 ends at 0x1450253. All direct branches in that interval land on
decoded starts. The prefix store at 0x1450114 writes 30 78 in memory.
The feature test at 0x1450133 gates the direct call at 0x1450159 to
0x144ff90. The other path uses two-byte groups and a one-byte tail with
the same lowercase alphabet at 0x455d40. The relocated panic location
ends in const-hex/src/lib.rs at 561:20.

Candidate `0x14500d0..0x1450253` has 341/387 bytes equal comparing the
relocatable object with the target. All 46 differences fall within the
12 four-byte ELF operands listed in REFS and offline.log. The mask excludes
only GOTPCREL (9), PLT32 (4) and PC32 (2) displacements with addend -4.
The verifier pairs each with a decoded instruction operand and checks its
target VA before exclusion. All 339 remaining bytes and the 24-byte LSDA
match. The helper independently agrees on 303 bytes outside four RIP
displacements, with both images supplying identical four table contents.
Flipping bit zero of the prefix at 0x1450117 fails the byte comparison.
Flipping bit zero at 0x145015a inside the masked call fails destination validation.

## Interpretation and limits

This supports a relocation-normalized published dependency match. Symbol
labels describe the probe. GOT addends are reported from target RELATIVE
records. The allocator, CPU feature cache, detection, panic, unwind and
error callees still require independent identity checks. Source paths differ.
There is no raw-equal body or whole-ELF claim.

The production crate uses its own scalar forwarder with response translation
in node115-raw-response-translation. Its other units cover routing, poll and
parameter states, permit pools, transaction and block reads, fee calculations
and serialization. Cargo builds those with evm, global-constants, the block
number and storage key crates and vendored zmij. The probe adds no production
dependency. For every split of bytes 0 through 255, both prefix and suffix
are encoded by the rebuilt dependency and checked against Python hex, the
real crate encoder, decoder and request params. These 514 cases include
0, 1, 2, 15, 16, 17 and 256 bytes. Host feature selection does not force
both paths. The enclosing poll, transport and crate compiler identity remain
open. A next check is the feature initializer behind GOT slot 0x64dfa68.
