# RE-005 · Validator vote key cleanup in the map path

Issue #3912, action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and comparison baseline `88ba56ee23`. All coordinates are unrebased ELF VAs.

## Question and evidence

The [vote drop packet](../RE-005-node115-wire-high-vote-drop/README.md) left
the 990-byte outcome shape open. The [vote maps packet](../RE-001-node115-alt-vote-maps/README.md)
already ties 0x4530e70 to a vote key. Its call at 0x4530e8f goes to 0x4535cb0.
Can Rust rebuild that withdrawn cleanup function and the precise outcome branch?

`src/main.rs` keeps the two governance vote key destructors, the outcome destructor,
settlement and settlement-key map drops from the independently authored decoder.
With four codegen units on the probe the resulting 82-byte STT_FUNC matches
0x4535cb0..0x4535d02 outside three 4-byte displacements. The 16-unit build
also matches those 70 bytes but its tail callee is 1,077 bytes long. That
negative build is rejected. The inferred key role depends on the caller and
on the outcome branch, since the instruction sequence alone is ambiguous.

## Comparison

The positive build has 72/82 raw-equal bytes, 70/70 outside operands, one
relocation-qualified window and zero whole raw-equal windows. Only this
rust-core dependency window is registered. `bodies.bin` contains the unmodified
linked Rust function. `records.json` holds both operand views, switch entries,
CFI, raw mismatch offsets, per-site helper comparisons and the rejected result.

The verifier uses the first packet's ELF reader and controls. PC32 at +42
selects a signed six-word switch table with destinations +55, +76, +55,
+55, +55, +77. GOTPCREL at +72 resolves to the sized deallocator through
a RELATIVE slot. PLT32 at +78 is the outcome tail to 0x4535540. Both ELF
images are checked. Kind evidence on the stripped target comes from the
instruction forms and dynamic relocation records. The allocator matches
outside its four operands and the outcome matches for all 850 bytes outside
35 fields, including matching CFI and LSDA. The outcome's 12 case offsets
and upper-partition callees are checked separately. Calls leaving the
partition are recorded without inspecting those lower bodies. No credit for
the outcome, transitive helpers, whole component or acceptance gates.

## Replay

From the repository root with Python 3.12, pyelftools 0.33, GCC 13, Linux
x86-64 and Rust 1.95.0 (59807616e 2026-04-14), run

```sh
p=research/work-items/RE-005-node115-wire-high-vote-map-drop
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_vote_map_drop_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Each of the two clean builds starts with an empty Cargo home and output tree.
Only the probe's CGU count changes between the positive and negative links.
Both use vendored dependencies, Rust 2021, ThinLTO, opt-level 3, overflow
checks and tikv-jemallocator 0.6.0 with stats and profiling. Neither the node
nor the supervisor is executed. See `offline.log` for the eleven mutation and
boundary controls per replay. The remaining 1,086-byte outcome shape needs
the second template drop destination to agree before accepting its caller.

The shared verifier stages workspace-relative paths for Cargo. Building
directly from different checkout roots changed the Rust symbol hashes
and the order of two map helpers in the 990-byte callee. The registered
82-byte body was identical. Staging preserves the lockfile and the source
trees, and allows comparing the full records exactly across checkouts.
