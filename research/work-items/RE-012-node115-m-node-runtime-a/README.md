# RE-012 #3927 listener bind operation cleanup on #115

Can a typed Rust ownership model reproduce the complete nested operation
destructor across both standalone bind polls and the inlined listener?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial review bf0aa906413e5f939677e90712503e713629347f, refreshed main
e19bacc9b70d89f3363025e9c1c03c364461c88c. Static ELF VAs. New code MIT.

The node-runtime gap under [lalalune #3927](https://github.com/lalalune/hyperliquid-source/issues/3927)
is valid based on local evidence. The narrower refresh of the two bind
sizes was already done in RE-012-node115-listen-bind-current. The catalogue
still compares 2429 source bytes with 2727 and 2722 native bytes.
RE-012-node115-node-runtime-function-inventory lists all three helpers as
private callees. RE-012-i3927-node-runtime-ownership-bind-unwind already
matched the first two with explicit offset tests and an external release
function. This packet adds the third complete comparison and regenerates
all three with nested Drop, an enum payload and actual std::io::Error
drop glue. No shared source, registry or gate changes.

## Evidence

Each Capstone-decoded parent has a direct call to the same local error
destructor used by the helper tail, followed by two stores of 2, argument
setup and the helper call. These are separate static edges, with no claim
that all paths perform both releases. The third parent contains the inlined
listener documented by RE-012-node115-listen-bind.

| Parent | Helper call | Complete helper | Tail destination |
|---|---|---|---|
| 0x2a64130 | 0x2a64614 | 0x2ac88f0..0x2ac8913 | 0x2ab0780 |
| 0x2b905a0 | 0x2b90a79 | 0x2cab610..0x2cab633 | 0x2c96c90 |
| 0x5a5e290 | 0x5a5f5d6 | 0x5a5ba20..0x5a5ba43 | 0x5a4b8f0 |

Byte tags at +136 and +128 and a word at +96 must each equal 3 to
release +104. Suspended owners and a failed result are inferred. Other
variant names and opaque storage are model choices. Taking the error drop
function's address preserves an outlined compiler body. Without that
anchor the initial optimized probe inlined error handling. The generated
callee measures 175 bytes versus 209 in each target and remains outside
the comparison. Original types, allocator, complete poll codegen, runtime
effects and whole-node identity remain unresolved.

Each unplaced 35-byte STT_FUNC differs from its target at the tail operand.
Replay evaluates the sole local PLT32 relocation at +30 using the sibling
call destination, then requires complete equality without masking. No raw
equality credit. candidates.json supplies three proposed rows sharing
body.bin. records.json retains source and target hex and callee hashes.
The counted payload test covers 100 state combinations. Each helper rejects
35 single-bit mutations, a truncation and a cross-copy redirection.

## Root replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU readelf 2.42,
rustc 1.95.0 (59807616e). Requires the authenticated FDE index under
work/index. Only the independent Rust test executes. The script uses
rustc +1.95.0 -O with --test and separately --crate-type=lib --emit=obj,
and readelf -wf on the static node. Use --write only to regenerate evidence.

```sh
p=research/work-items/RE-012-node115-m-node-runtime-a
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor ran at initial review. make verify initially reported the
preexisting tools/elf_index.py digest mismatch and passed after main
advanced to e19bacc9b without local repairs.
