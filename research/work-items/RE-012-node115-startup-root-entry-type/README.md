# RE-012 — Must the model carry startup roots as `RootNodeIp`?

- Component ID: `node-runtime`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `5af2742980` (origin/main). Model files read: `src/node-runtime/src/gossip_config.rs`,
  `gossip_config/startup.rs`, `gossip_config/file.rs`, `local_abci_state.rs`.
- Claim status: observations from the pinned ELF, two labelled inferences, and one decision.
- Scope: the vector the local-state check queries and hands to startup `0x5644fd0`. That covers
  the root arm, the validator arm, the shared `+0x98` slot, the stale copy, the `UseLocal`
  collector handoff and the explicit-root move into `GossipConfigInner.root_node_ips`.
- Excluded: the interior of collector `0x3d6dc40`, the read-guard type, the log template encoding,
  and branches that leave the decoded ranges (`0x2ade00b`, `0x2ade3b5`).

The ELF was read as data and never executed. No network, key or dataset was used.

## Question

Review of the startup-roots packet asked whether the model should build startup roots as
`RootNodeIp` entries directly. #115 moves the root vector into the configuration as it is,
while the model's `GossipConfigInner::for_roots` converts a `Vec<Ipv4Addr>`.

## Decision

Keep the model's `Ipv4Addr` boundary. Do not change the types of `prepare`, `LocalStatusPlan`,
`resolve_join` or `default_for_chain`. The two element types have the same layout. The model's
conversion keeps the buffer, capacity, order and duplicates, as the #115 move does. Every copy
#115 makes has exact length, whatever capacity its source has, and so does every model copy. A
new test pins all of this, and five model mutations show that the test is sensitive to it.
Changing the types would alter no
behavior and would touch `default_for_chain` alone at 26 call sites in 21 Rust files. Those
include packet drivers whose outputs are pinned.

## Evidence (observations, re-derived by `verify.py`)

| Site | Bytes show | Meaning |
| --- | --- | --- |
| `0x2addf95..0x2addfb0` | `rdi = [state+0x88]`, `rbx = state+0x98`, `je 0x2ade2d0` on null | A present gossip configuration selects the root arm. Both arms run with `rbx` = slot `+0x98`. |
| `0x2addfb6..0x2addfec` | guard via slot `0x64e73a8` → `0x5646000`, deref via `0x64e73b0` → `0x565c340`, `add rax, 0x10`, `call 0x2323340` with `rdi = rsp+0xe0` | Copies `root_node_ips`. The offset `0x10` and the three-word size come from [field types](../RE-012-node115-gossip-config-field-types/records.json), pinned by digest. |
| `0x2addff1..0x2ade00b` | `lock xadd [r12], -0x10` when the first word from `0x64e73a8` is zero | The guard is dropped after the copy. |
| `0x2323340..0x23233be` (FDE) | `r12 = [rsi+0x10]`, `r15 = [rsi+8]`, `r14 = r12*4`, alloc slot `0x64df480`, `memcpy` (GLOB_DAT `0x64df508`), stores `(r12, ptr, r12)`; empty: `(0, 1, 0)`; the failure path passes `1, r14` to `0x64df498` | Exact-length copy of four-byte elements: capacity equals length, and an empty copy uses pointer 1. |
| `0x2ade081..0x2ade127` | message `(0x6059d3, 0x27)` = `using root node ips` (19 << 1 \| 1); template `0x43099f` contains `[root_node_ips: `; formatter pairs at `rsp+0x88..0xb8`: `0x2e41fb0`, `0x24a7c50`, `0x2600610`, `0x2600010`; fourth value `rsp+0x120` holds `r15 = rsp+0xe0` (no `r15` write between) | The root arm logs the copy itself. |
| `0x2600010` → `0x22f4960` (FDEs) | `[`, then entries at stride 4 (`add r12, 4`) through vtable `0x6433240` (`drop 0`, size 8, align 8, fmt relocated to `0x26a0fe0`), then `]` | List Debug over references to four-byte entries. |
| `0x26a0fe0..0x26a1108` (FDE) | `Ip`, `(` or alternate `(\n`, field via `0x25eade0`, `,\n`, `)` | Debug of the single-field tuple variant `Ip(..)`. |
| `0x25eade0..0x25eade9` (FDE) | `mov rdi, [rdi]`; `jmp [0x64e1068]`; `0x64e1068` relocated to `0x16885f0` | The field is `Ipv4Addr`: [RE-002](../RE-002-node115-address-display-source/README.md) rebuilds `0x16885f0` from Rust 1.95.0 `Ipv4Addr` Display. |
| `0x2ade2d0..0x2ade449` | collector `call 0x3d6dc40` with `rdi = rsp+0xe0`; message `(0x605a0b, 0x31)` = `using validator node ips`; template `0x43460d` has no `root_node_ips`; three formatter pairs, none `0x2600010` | The validator arm writes the same stack vector and never prints it. |
| `0x2ade44f..0x2ade482` | `[rbx+0x10] = [rsp+0xf0]`; `movups [rbx], [rsp+0xe0]`; no `rbx` write after `0x2addf9c` in either decoded arm | One tail stores either arm's vector in slot `+0x98`, as [local-status-round](../RE-012-node115-local-status-round/README.md) records. |
| `0x2add754..0x2add8e6` | `rbx = state+0x98` at `0x2add754`; `rbp = [state+0xa8]`, `r13 = [state+0xa0]`, alloc `rbp*4`, `memcpy`; empty `r15 = 1`; `[rsp+0x1f0] = rbp`; the source capacity `[rbx]` is read once, at `0x2add8a0`, to size the release of `[state+0xa0]` through slot `0x64df4a0`; the result is stored as `(r14, r15, r14)` with `r14 = [rsp+0x1f0]` | A stale decision copies the `+0x98` vector at exact length. The copy's capacity word is the length, whatever capacity the source had. |
| `0x5644feb..0x5644ffc`, `0x56453e4..0x5645449` | `neg [rdx]` / `jno 0x56453e4`; `[rsp+0x148] = [rdx+0x10]`, `movups [rsp+0x138], [rdx]`; no call or branch; config base `rsp+0x128` | Startup (slot `0x64e74d0` → `0x5644fd0`) moves the explicit `(cap, ptr, len)` words into `root_node_ips` (`+0x10`) unchanged. |
| `0x2b42262..0x2b422a3` | `call 0x3d6dc40` with `rdi = rsp+0x430`, then the three words move to `[rsp+0x10]`, `rbp`, `r12` | `UseLocal` hands the collector result on without copying it (see [join roots](../RE-012-node115-gossip-join-roots/README.md)). |

## Inferences

1. In #115 the slot `+0x98` holds `Vec<RootNodeIp>`. The root arm stores a copy of
   `root_node_ips` there and prints its entries as `Ip(<Ipv4Addr>)`. The validator arm writes
   the same stack vector, which one tail consumes, so a statically typed source gives the
   collector `0x3d6dc40` the same element type. That arm has no Debug witness of its own.
2. Startup's explicit argument is `Option<Vec<RootNodeIp>>`. NEG/JNO tests its first word, and
   its words become `root_node_ips` without conversion.

Both element types have size 4 and alignment 1. The #115 stride, the `4 * len` allocations,
the empty pointer 1 and the 1 passed on allocation failure all agree with that layout. `Ip(Ipv4Addr)` is the only variant, so
the enum has no tag.

## Model comparison

The model types the vector as `Vec<Ipv4Addr>` in `prepare`, `LocalStatusPlan::Query`,
`resolve_join` and `default_for_chain`. `for_roots` maps it with
`into_iter().map(RootNodeIp::Ip).collect()`. Rust 1.95.0's in-place collection reuses the source
buffer when the layouts are equal, and the new test pins that. In the release object (see
[validation.txt](validation.txt)), `default_for_chain` loads and stores the three words with no
loop, like `0x56453ec..0x56453fb`. Its only allocation builds the empty-roots error message.

[`startup_root_entries.rs`](../../../src/node-runtime/tests/startup_root_entries.rs) feeds three
entries with a repeated address in a capacity-7 buffer:

- `explicit_roots_move_into_the_configuration_unchanged` checks `default_for_chain` and
  `GossipStartup::resolve` with explicit roots on all four chains: same buffer, capacity 7, and
  `[Ip(a), Ip(b), Ip(a)]`.
- `root_arm_and_stale_handoff_make_exact_length_copies` checks that `prepare` at age 541 s
  copies the roots at capacity 3 into a new buffer. A stale join (`20_100 >= 100 + 20_000`) then
  copies them again at capacity 3, with duplicates and order kept.
- `validator_lists_move_without_a_copy` checks that `prepare` without roots, and `resolve_join` on
  `UseLocal`, keep the collected buffer and capacity 7.
- `stale_validator_plan_is_copied_at_exact_length` keeps a validator list with capacity 7 in the
  plan, as the validator arm stores the collector's vector in `+0x98`. A stale join then copies it
  into a new buffer at capacity 3.

[`model_controls.py`](model_controls.py) applies five mutations, one at a time, and restores the
sources each time:

- `for_roots` copies;
- `prepare` over-allocates;
- the stale arm reserves capacity;
- `prepare` copies the validators;
- the stale arm keeps the source capacity.

Each mutation fails exactly its named tests.

### Review fix

Review found that the first version did not pin the stale copy for a source with spare capacity.
Replacing `peers.clone()` with a copy that keeps `peers.capacity()` passed every test, because the
only stale join ran on a plan built by `prepare`'s exact-length copy of the roots. The fourth test
and the fifth mutation close that gap. `verify.py` now also decodes `0x2add754..0x2add8e6`: it pins
the `(len, copy, len)` result write and checks that `[state+0x98]` is read only to size the
release. Two new corruption controls cover these checks.

## Remaining differences and unknowns

- The model emits neither WARN line. To model them, format `GossipConfigInner.root_node_ips`.
  Its `RootNodeIp` Debug already renders `Ip(a.b.c.d)`, so this needs no type change.
- `hl-node` `NonValidatorGossip::check_checkpoint` collects `root_ips()` into a temporary vector,
  and `prepare` then copies it. #115 copies once, under the guard, with `0x2323340`. The extra
  allocation is not observable.
- [Validator IP collector](../RE-012-node115-validator-ip-collector/README.md) shows what `0x3d6dc40`
  reads and that it emits in ascending key order. Each element is the four bytes at profile value
  `+0x38`. It also finds a third caller, the local restore `0x2cc1120`.
- Only linear ranges are decoded. The slow path `0x2ade626` and the branch `0x2ade3b5 → 0x2ade57f`
  are not followed.

## Reproduce

```
python3 research/work-items/RE-012-node115-startup-root-entry-type/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test startup_root_entries
cargo +1.95.0 test --locked --offline --release --manifest-path src/node-runtime/Cargo.toml --test startup_root_entries
CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-startup-root-entry-type/model_controls.py
```

These need Python 3 with capstone 5 and Rust 1.95.0, and they run offline. `verify.py` checks the
binary digest through `tools/x86_115.load_image`. It then mutates copies of the image in memory
for 19 corruption controls. Each control must be rejected by the check it names.

## Results and limitations

- `verify.py`: all observations above hold, and 19 of 19 corruption controls are rejected.
- Tests: 4 of 4 pass in debug and in release.
- Model controls: 5 of 5 mutations fail exactly their named tests, and the sources are restored.
- No progress gate is requested. This settles a type question; it adds no matched bytes.

Next question: the two WARN lines are modelled in
[startup IP warnings](../RE-012-node115-startup-ip-warnings/README.md); `prepare` does not emit them yet.
