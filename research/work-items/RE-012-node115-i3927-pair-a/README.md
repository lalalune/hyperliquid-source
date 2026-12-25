# RE-012 / #3927 — Cancellation of connection checks and node connections

Component `node-runtime`, worker A. Can Rust-generated async destructors reproduce
four previously unregistered cleanup bodies, including their exceptional exits,
and distinguish two implementations with the same layout?

Linux x86-64 `artifacts/node/115/hl-node`, release #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial HEAD `7e3a3e2f96ee21726add273531791fe1555c8eb8`. The shared checkout
advanced during analysis. The reference for verification is
`e66749bc19166b3e5412517ffb857d91c98f686a`. Independent MIT source in
[probe.rs](probe.rs) is pinned by [records.json](records.json) and the manifest.

## Baseline and result

The updated [inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
lists all four as C private callees. The seed catalogue has no inferred seeds.
The verifier checked the inline registry and each referenced shard separately
for interval overlap. These four had no previous registration. The reference
has 709 aligned first-party runtime windows. The two listener poll extent
mismatches remain open. No registry change, new coverage total or gate requested.

| #115 ELF VA range, exclusive end | Incoming direct calls in the two parents | Raw bytes | Outside PLT32 | Placed |
|---|---|---:|---:|---:|
| `0x2aac810..0x2aac871` | `0x2acff5e` | 81/97 | 81/81 | 97/97 |
| `0x2aace80..0x2aacee1` | `0x2ad3f86` | 81/97 | 81/81 | 97/97 |
| `0x2aace10..0x2aace71` | `0x2ad0068`, `0x2ad4090` | 81/97 | 81/81 | 97/97 |
| `0x2a9fee0..0x2a9ff5a` | `0x2ad007a`, `0x2ad40a2` | 109/122 | 102/102 | 122/122 |
| **4 full FDEs** | **6 sites** | **352/413** | **345/345** | **413/413** |

Unlinked classification over four targets is zero raw-equal, four equal
outside relocations, zero unmatched. Placement gives four exact byte comparisons
under the local bindings below. This uses three complete compiler STT_FUNCs,
one applied twice with different helper addresses. Each corresponding 16-byte
exception table also agrees exactly, separately from the code counts.

## Evidence

All addresses are ELF VAs. File offsets for these code windows subtract
`0x1000`. [verify.py](verify.py) looks up the unwind index, checks the
CIE encoding and decodes each FDE range and LSDA pointer. It decodes every
instruction in the four bodies and both parent ranges with Capstone.
[records.json](records.json) preserves FDEs, the byte listings, selected
parent instructions, compiler bytes, relocation records and placed bytes.

* Parents `0x2accee0..0x2ad0db0` and `0x2ad0db0..0x2ad4db7` load
  `0x6447870` at `0x2acf6c5` and `0x2ad36b5`. Its RELATIVE addend
  `0x445db6` and the following length, line and column identify
  `node/src/connections.rs` line 224 column 22. Both reference
  `connection_checks` at `0x6055a3` and `handle_node_connection` at
  `0x6056c8`. The parent frame pointers at +0x210 and +0x180 respectively
  lead to the two 97-byte layouts. The 122-byte layout starts at +0x168.
* For the large pair, outer byte +0x2e00 equal to zero releases +0x10.
  State 3 reads +0x2dfa. Inner zero releases +0x1ea8, inner 3 releases
  +0xf28 and clears +0x2df9 on return or unwind. Other values return.
  For `0x2aace10` the corresponding offsets are +0x2dd0, +0x10,
  +0x2dca, +0xf18, +0x1e38 and +0x2dc9.
* At `0x2a9fee0`, state zero at +0x2e88 jumps to `0x2ab9750` on
  the original input. State 3 applies the smaller layout at +0xa8.
  Thus the two nested state bytes are +0x2e78 and +0x2e72. The compiler
  emits the nested dispatch inline. No indirect call occurs in these four
  bodies. The LSDA call-site rows map the five-byte call at +0x44 to
  +0x52 in each short body and +0x5d to +0x6b in the longer body.
  Both landing paths clear the same byte as normal return before resuming.

## Implementation and comparison

The Rust model uses nested async functions and takes their drop addresses.
Rust supplies state dispatch, ownership transitions, flag stores and landing
pads. Stream, job and timed resource types are layout stand-ins. Observed
copy sizes are 0x98, 0xf00 or 0xf10, and 0xf70 or 0xf80 respectively.
The flag, timing inputs, saved locals and type names model a possible layout.
The three resource drops are opaque, potentially unwinding boundaries.
The model omits real I/O, polling behavior and helper implementations.

Every mask is exactly one four-byte compiler R_X86_64_PLT32 field, with
addend -4. The short offsets are 0x2a, 0x36, 0x45 and 0x5d. The long
offsets are 0x2a, 0x30, 0x4d, 0x5e and 0x76. Placement computes
`S - 4 - (start + offset)` using destinations from outside these four
windows. No target operand is copied into compiler output.

| Rust job and timed drops | Independent parent calls | Predicted destinations |
|---|---|---|
| 463 words beyond stream, parent A | `0x2acff1e`, `0x2ad07bc` | `0x2aa59f0`, `0x2aa9d60` |
| 463 words beyond stream, parent B | `0x2ad3f46`, `0x2ad47c9` | `0x2aa7750`, `0x2aaaac0` |
| 461 words beyond stream, both | `0x2ad0025`, `0x2acfee4` and `0x2ad404d`, `0x2ad3f0f` | `0x2aa1c40`, `0x2aa7210` |

Each timed helper first calls the predicted job drop at input +0x70.
The [wave 9 packet](../RE-012-i3927-node-runtime-first-party-logic-wave9/README.md)
already compared those timed helpers as S124. The stream destination is
independently called at `0x2acddcd` and `0x2ad1de8`. The final call uses
`_Unwind_Resume@plt` at `0x63f0a50`, checked through its JUMP_SLOT.
These are local placement hypotheses grounded in other #115 sites.
A whole-program linker did not resolve them.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils
2.47, Python 3.14.10 and Capstone 5.0.7, use the following offline commands.

```sh
p=research/work-items/RE-012-node115-i3927-pair-a
sha256sum artifacts/node/115/hl-node
python3 -B -O "$p/verify.py" --base
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds twice sequentially with one codegen unit, using the
exact flags in the records. There is no Cargo graph, lockfile or linker.
Only `work/i3927-pair-a/` receives scratch output. Omit `--base` after
registration to replay the binary and compiler checks independently of the
historical overlap check. No captured binary or generated object runs.

[validation.log](validation.log) covers two identical objects and exact
record replay. All 29 mutations were rejected, including each relocation,
a state displacement per body, truncated bodies and changed landing offsets.
Swapping the two large layouts' helper bindings at the same VA also fails.
Repository-wide checks are assigned to the coordinator. No network or PR
query was performed. This packet leaves the actual Rust types, helper bodies,
full unwinding and runtime identity open. The next comparison is the 316-byte
job destructor at `0x2aa1c40`, shared by the check paths.
