# RE-001 foundation-b: upper node IP updater launch

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issues #3906 and #11390. Baseline `c8e975e04a`. New evidence and verifier: MIT.

## Bounded result

The open 473-byte FDE at `0x5a7e360..0x5a7e539`, previously a
`base/src/lu.rs` census lead, launches a task named `node_ip_updater`.
This resolves the concrete task behind that generic utility attribution.
The task name is 15 bytes at `0x93b78b`; the launch call is at `0x5a7e471`
to `0x15d6730`, with selector 1. This is static observation, not a reconstruction
of the launch helper, updater behavior, or ownership of its caller.

The future vtable at `0x64b8fa0` has relative-relocation destinations
`0x5a3be70` (drop) and `0x5a7e540` (poll), size 320 and alignment 8.
Allocation requests 320 bytes. The function increments two reference counts
from input fields at offsets `0xb0` and `0xc0`; its exceptional paths decrement
them. It captures 20 bytes from input offset `0x160`. These are layout observations;
the nominal types and meaning of those fields remain unknown. The input branch
at offset `0x20` and call to `0x521b4d0` remain to be reconstructed.

`records.json` pins the complete launch, drop and poll FDE bodies and records
the launch's direct calls. `launch.asm` retains the entire launch disassembly,
including indirect calls and exceptional paths. The verifier checks the actual
ELF relocation addends for the future vtable rather than interpreting the zero
placeholder pointer bytes as destinations. No function boundary is inferred
from a panic location or source-path string.

## Limits and next step

No byte window is registered, no Rust equivalence is claimed, and no acceptance
gate changes. The larger poll/drop bodies are hashed for follow-up, not credited
or claimed fully analyzed. Indirect allocator, synchronization and unwind calls
remain closure gaps. Next: inspect the poll state machine at `0x5a7e540`, identify
the captured 20-byte value, and establish which networking component owns the
updater before implementing it. The launch's generic utility source reference
alone is insufficient to assign the entire task to foundation.

An earlier iterator lead at `0x4da39a0` was rejected by the registration guard
because RE-006 already registers it. Its temporary experiments remain in ignored
`work/`; no duplicate candidate or registration is included here.

## Reproduction and controls

Python 3.12.3, GNU objdump 2.42; Linux x86-64. Static parsing only:

```sh
python3 -B research/work-items/RE-001-i3906-b-node-ip-launch/verify.py
python3 -B -m unittest tests.test_foundation_b_node_ip_launch_115 -v
python3 tools/byte_window_overlaps.py
make verify test catalogue-check
```

`offline.log` records the static result and six controls, including corrupted
task text, allocation layout, capture offset, direct call target and artifact
digest. Rebuilt node execution, networking and chain actions were not performed.
No imported evidence or source implementation was modified.

## Synchronization result

The first push attempt rejected an overlap between the earlier local key-search
window `node115-foundation-b-key-search-57fa110` and incoming main's
`node115-btree-search-keys-57fa110` in `dep-rust-alloc-02.json`. Only the local
duplicate registration was removed. Its independently compiled evidence remains;
the local key-search shard now registers the other three functions. No foreign
shard was edited. This correction removes duplicate coverage, not a byte mismatch.

The full `make test` run was stopped during synchronization because the checkout
was changing; no full-suite pass is claimed. Targeted checks are rerun after merge.
