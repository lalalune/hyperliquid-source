# RE-001 #11389 #3929: resolve optional quantity field serializer copies

Worker 37; DEX-registry research allocation, dependency implementation.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Coordinates are ELF virtual addresses. Static inspection only; no target execution.
Source snapshot and original source/evidence file hashes are in `inputs.json`.
New replay code is independently authored, MIT.

## New question and observations

The exact-copy registry allocates two 92-byte bodies to DEX-registry because
both match the compiler output used for the `sub_deployers` seed at
`0x44f9180`. It explicitly leaves their differing referents and concrete types
unresolved. This packet resolves those referents, independently of worker 37's
previous pair-serializer/transitive packet. It does not repeat that packet.

| Complete body | String reference | Length | Tail destination |
| --- | --- | --- | --- |
| 0x43cbb90..0x43cbbec | 0x7ca6be: `excessBlobGas` | 13 | 0x3d3ee70 |
| 0x43cc450..0x43cc4ac | 0x7ca697: `baseFeePerGas` | 13 | 0x3d3ee70 |

Both test byte `serializer+0xb`. When nonzero they call `0x41c6110`
with the corresponding field string. A returned tag of 2 continues to the
value serializer; other tags store the error payload with the high-bit sentinel
and return. The zero flag skips the field-name write. Both successful paths
tail-jump to `0x3d3ee70`. Every operand and instruction boundary is checked.

The complete 1,270-byte callee at `0x41c6110..0x41c6606` is raw-equal to the
retained rmp 0.8.14 `write_str` compiled output. The complete 244-byte callee
at `0x3d3ee70..0x3d3ef64` matches the retained Alloy-serde 2.6.1
`quantity::opt::serialize` output outside its three existing four-byte
relocations (235 raw-equal bytes). Each wrapper has 80/92 raw-equal bytes and
three four-byte relocation operands. Four complete bodies are checked: one
raw-equal and three relocation-qualified, with zero unmatched in this sample.

All extents are parsed afresh from actual `.eh_frame` FDEs, constrained to
`.text`, and completely decoded. `observations.json` retains source and target
bytes, file offsets, disassembly, hashes, differences, comparison counts and
resolved references. No new masks are introduced; no machine code is placed
or synthesized. `inputs.json` retains the original registry metadata and masks.

## Inferences and limits

These wrappers serialize named optional quantity fields associated with
Ethereum header data. The literal references and the matched Alloy callee
support that interpretation; they do not identify the exact enclosing Rust
struct or all generic type arguments. The DEX-registry label is an inherited
research allocation, not demonstrated first-party ownership. This resolves a
concrete ambiguity in two already registered compiled matches without changing
any catalogue or claiming new coverage.

No fresh Rust build, reconstructed function implementation or target behavioral
execution is claimed. Existing licensed compiler outputs are authenticated and
recompared. Versions describe those recorded builds, not a recovered node lock.
The optional quantity body's three outgoing relocations remain unbound here;
helper/data/exception closure, enclosing caller identity and whole-component
identity remain open. The next bounded question is whether its outgoing callees
identify the scalar width and serializer specialization. No full-scope gate
change is requested.

## Reproduce and controls

From the repository root, with Python, pyelftools and Capstone:

```sh
python3 -B research/work-items/RE-001-i11389-r6w37-optional-quantity-fields/replay.py
python3 -B -m unittest tests.test_fde_extents tests.test_byte_progress_gottpoff_rsp
(cd research/work-items/RE-001-i11389-r6w37-optional-quantity-fields && sha256sum -c MANIFEST.sha256)
git diff --check
```

Replay has no required arguments. It authenticates the full captured ELF,
original compiler body containers and evidence records, then compares all live
results with frozen observations. `--record` is an explicit authoring mode;
normal replay never updates evidence. Inputs must have the exact recorded
hashes and file offsets; drift is rejected. Tool versions are in
`environment.json`. No network, node/visor execution or external service is used.

The replay passes 1,686 negative controls: all 1,662 unmasked bytes independently
mutated; four truncated bodies; eight shifted/truncated FDE boundaries; six
redirected references; six mutated/truncated/extended field strings. Each
redirect first passes the original relocation-masked comparison and then fails
the independent destination check. The existing masked comparators alone could
not establish these field/callee identities. The focused suite passes 24 tests.
See `replay.log`, `focused-tests.log`, `doctor.log` and `verify.log` for raw results.
`make doctor` reports analysis ready, with exact rebuild evidence still missing.

`make verify` passed artifact/signature checks, 39 imported-file checks and
10,599 existing packet manifests (76,997 entries; one grandfathered row).
The new packet manifest is additionally verified directly after creation.
