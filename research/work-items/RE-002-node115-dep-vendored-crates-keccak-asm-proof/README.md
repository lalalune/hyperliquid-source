# RE-002 #3929 · keccak-asm state and six #115 callers

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `9ec5f780ecdb112366fdb99e1096568d990782c7`. Static only. The scope is this packet.

## Result for integration

The six existing alloy-primitives 1.6.1 ThinLTO windows improve from
1,949 to 2,041 matching bytes out of 2,041. These are replacement
candidates for the coordinator, with no additional extent or gate claim.
The verifier reads the source bodies and comparison records from
[external slots](../RE-002-node115-thinlto-external-slots-link/README.md).
It checks their SHA-256 values, matches all seven relocation positions per
body to a fresh object and resolves the remaining four zero fields each
(two absorb calls, squeeze and panic location). It retains the three earlier
bindings and checks their decoded destinations too. No masks or target
operands copied. The 24 fields account for 92 changed bytes, since four
bytes already agreed. See [offline.log](offline.log) for each body hash.

| ELF start | Input model | Previous | Placed ThinLTO | Fresh probe |
|---|---|---:|---:|---:|
| 0x1435bd0 | u8 length then bytes | 323 | 339 | 339 |
| 0x144aca0 | same | 323 | 339 | 339 |
| 0x467eee0 | same | 323 | 339 | 339 |
| 0x5bd6a30 | same | 327 | 339 | 339 |
| 0x144fe30 | slice | 322 | 338 | 338 |
| 0x467ed80 | pointer and length at +8 and +16 | 331 | 347 | 326 |

Both fresh three-word and borrowed Vec probes differ at the same 21
positions in the last body, including r15 instead of r14 for the pointer.
The earlier source build is essential for that exact comparison. The
probes model inputs and do not establish original types. All six extents
are checked against actual PC-relative FDE fields using the index for
lookup. Capstone follows conditional branches, jumps and fallthrough from
entry, with the checked subtraction panic treated as divergent. Every
decoded instruction must be visited and the return must end the FDE.
Changing the first absorb displacement by XOR 8 in memory redirects it
to squeeze and must fail the CFG reference check independently of hashing.

## Identity and limits

The vendor inventory lists only src/state.rs and build provenance gives
the directory at file offset 0x43fdde. Both leave version empty. The full
61-byte path starts at 0x43fdc1. Its RELATIVE pointer at 0x63f6008 and
length, line 113, column 40 are reproduced by compiling the unchanged
state file with an explicit path remap. The coordinate is the checked
subtraction in final padding. Across ten pinned crates.io archives the
0.1.0–4 group has that expression at 118:40 and 0.1.9 at 119:40.
Only 0.1.5–8 agree, all with byte-identical state.rs. The log records
archive VCS revisions and file hashes. No unique release, local changes
elsewhere, original feature set, full Cargo graph or private caller
ownership can be determined. The source is BSD-3-Clause and stays in
the external archives. The independent Rust probe uses an FFI declaration
in place of building the digest facade or linking a runnable program.

The code checks 136-byte absorption, pad 1, final high bit and 32-byte
squeeze through the compiled Keccak-256 specialization. The two GOT
RELATIVE slots lead to 0x633a380 and 0x633a460 inside the independently
[rebuilt native object](../RE-002-node115-keccak-native-link/README.md).
The complete 1,613 bytes are rechecked. Its sha3-asm 0.1.9 generator pin
does not imply keccak-asm 0.1.9. The panic slot reaches 0x1681e40,
identified by the [core comparison](../RE-002-node115-p256-keccak-sha2-link/README.md).
memcpy and memset remain dynamic imports. Placement depends on measured
ELF data addresses. No whole-link layout, runtime behavior, unwind metadata
equivalence or additional callers are claimed.

## Replay

Use rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3, Capstone 5.0.7,
pyelftools 0.32 and the existing node-115-fde.tsv. The archive hashes
come from the crates.io sparse ke/cc/keccak-asm index. Stage only missing
build inputs, then replay offline from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-keccak-asm-proof
mkdir -p work/kpins
while read -r hash name; do
    test -f "work/kpins/$name" || curl -fsSL "https://static.crates.io/crates/keccak-asm/$name" -o "work/kpins/$name"
done < "$p/pins.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > work/keccak-replay.log
cmp "$p/offline.log" work/keccak-replay.log
```
