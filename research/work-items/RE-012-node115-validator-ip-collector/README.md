# RE-012 — What does validator IP collector `0x3d6dc40` read, and in what order does it emit?

- Component ID: `node-runtime`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `b79bcc3d07` (origin/main), with the startup-root-entry review fix applied. Model
  file: `src/node-runtime/src/home_node.rs`.
- Claim status: observations from the pinned ELF (static decoding and interpretation of #115 code),
  two labelled inferences, and a model function that replays the observed cases.
- Scope: collector `0x3d6dc40` (FDE `0x3d6dc40..0x3d6e05c`, 1,052 B), every reference to it, the
  iterator that its three callers build for it, and its callees `0x37c5980` (set iterator) and
  `0x4554cb0` (ring search). The set getter `0x46f3fc0` and the three set initializers run as inputs.
- Excluded: where `B` comes from in `UseLocal` and in the local restore, what the local restore does
  with the result, what writes the profile map, the growth call `0x43bd910` (unreachable for the
  shipped sets, see below), the unwind path, and the WARN lines.

The ELF was read as data and never executed. No network, key or dataset was used.

## Question

[Startup root entry type](../RE-012-node115-startup-root-entry-type/README.md) left the interior of
`0x3d6dc40` open. The validator arm of the local-state check and `UseLocal` both call it, and the
model's `validators` and `checkpoint_validators` callbacks leave the order of its result to the
caller. What does it read from state `+0xb9a` and `+0xd88`, and in what order does it emit?

## Answer

0. Three functions call the collector, and nothing else refers to it: the validator arm of the
   local-state check (FDE `0x2adce40`), `UseLocal` (FDE `0x2b41b70`) and the local restore
   `0x2cc1120`. The earlier packets named only the first two. All three build the same iterator.
1. The chain byte at `B+0xb9a` selects one of three four-key sets through getter `0x46f3fc0`.
   Bytes 1, 2 and 3 return statics `0x64fdb50`, `0x64fdb70` and `0x64fdb30`. Byte 0 panics with
   `invalid chain` (`l1/src/chain_ext.rs:109:29`).
2. The collector walks that set in ascending byte order of the 20-byte keys. It looks each key up
   once in the profile map at `B+0xd88+0xd0`. A key without a profile is skipped. For a key with a
   profile it pushes the four bytes at value `+0x38`. Profiles of other keys are never read, and
   equal IPv4 values are all kept.
3. The first hit allocates 16 bytes, which is capacity 4. Without a hit the result is `(0, 1, 0)`
   and nothing is allocated. Each shipped set has four keys, so the result never grows.

So in the validator arm, the `+0x98` vector can have spare capacity: two hits give length 2 and
capacity 4. That is the case the startup-root-entry review fix pins for the stale copy.

## Evidence (observations, re-derived by `verify.py`)

| Site | Bytes show | Meaning |
| --- | --- | --- |
| `.text`, `.rela.dyn` | Every four-byte displacement in `.text` that reaches `0x3d6dc40` from the end of its field: three, each the end of a `call 0x3d6dc40` in the linear decode of its FDE, at `0x2ade34e` (FDE `0x2adce40`), `0x2b42277` (FDE `0x2b41b70`) and `0x2cc2f47` (FDE `0x2cc1120`). No relocation has addend `0x3d6dc40`. | Three direct callers. No table, vtable or address-taking instruction holds the collector. |
| `0x2ade2d0..0x2ade353` | `r14 = [[rsp+0x10]+0x90]`; `movzx edi, byte [r14+0xb9a]`; `call [0x64e5be8]`; `add r14, 0xd88`; ten words at `rsp+0x20`: `(some, 0, root, height, some, 0, root, height, length, r14)` from the returned `(root, height, length)`; `call 0x3d6dc40` with `rdi = rsp+0xe0`, `rsi = rsp+0x20` | The validator arm builds the iterator over the selected set and captures `B+0xd88`. |
| `0x2b421f4..0x2b4227c` | `movzx edi, byte [rbp+0xb9a]`; `call [0x64e5be8]`; `lea rcx, [rbp+0xd88]`; the same ten words at `rsp+0x70`; `call 0x3d6dc40` with `rdi = rsp+0x430` | `UseLocal` builds the same iterator. |
| `0x2cc2ead..0x2cc2f4c` | `rbx = [[rsp]+0xe0]`; `movzx edi, byte [rbx+0xb9a]`; `call [0x64e5be8]`; `add rbx, 0xd88`; the same ten words at `rsp+0x140`; `call 0x3d6dc40` with `rdi = rsp+0xec0` | The local restore builds the same iterator. |
| slot `0x64e5be8` | RELATIVE `0x46f3fc0`; statics `0x64fdb50/70/30` RELATIVE `0x46e7ff0`, `0x46e87c0`, `0x46e83c0` | Getter and initializers, as [chain set selectors](../RE-015-node115-chain-set-selectors/README.md) records. |
| `0x37c5980..0x37c5b96` | remaining count `[rdi+0x40]`; len `u16 [node+0xe6]`; parent index `u16 [node+0xe4]`; key at `node + 8 + 20*i` | BTree leaf-order iterator over 20-byte keys with no values. |
| `0x3d6dc94..0x3d6dcac` | `rbx = [it+0x48]`; `r15 = [rbx+0xd0]`; `cmp` with `0x8000000000000000`; `jne 0x3d6dd70` | `i64::MIN` in the first map word selects the tree form; any other value is a ring capacity. |
| `0x3d6dcb2..0x3d6dd64` | root `[rbx+0xd8]`, height `[rbx+0xe0]`; keys `node+0x3d0` (stride `0x14`, `memcmp` of 20 bytes); values `node+8` (stride `0x58`); len `u16 [node+0x4ae]`; edges `[node+8*i+0x4b0]`; a miss at height 0 continues the walk | Tree search. |
| `0x3d6dd70..0x3d6ddb6` | `call 0x4554cb0` on `rbx+0xd0`; `Err` or index `>= [rbx+0xe8]` continues; physical index `(i + [rbx+0xe0])` wrapped by `[rbx+0xd0]`; row `[rbx+0xd8] + 0x70*i`, value at `+0x18` | Ring search over `(cap, buf, head, len)`. `0x4554cb0` compares 20 bytes at row `+0` with stride `0x70`. |
| `0x3d6ddba`, `0x3d6dfa0` | `mov ebx, dword [value+0x38]` | The pushed element is the four bytes at value `+0x38`. These are the only dword loads. |
| `0x3d6ddbd..0x3d6dde6` | `mov edi, 0x10`; alloc slot `0x64df480`; store; `[rsp+0x18] = 4`, `[rsp+0x28] = 1` | First hit: capacity 4, length 1. |
| `0x3d6dfa9..0x3d6dfd1` | full when `len == [rsp+0x18]`; `call 0x43bd910` with `(len, 1, 1, 4)` | Growth by one four-byte element of alignment 1. |
| `0x3d6dffb..0x3d6e00a` | `(0, 1, 0)` | No hit: an empty vector with the dangling pointer 1. |

The collector's only callees are `0x37c5980`, `0x4554cb0`, `0x43bd910`, `memcmp` and the
allocator slots, plus `_Unwind_Resume` on the unwind path.

## Interpretation (observations)

`verify.py` uses `tools/x86_115.Machine`. It runs `0x37c5980`, `0x4554cb0`, `0x37090e0` and
`0x34bd400` as #115 code. `memcmp`, `memcpy`, `memmove` and the allocator are hooks; the
deallocator and the allocation-failure slot must not be reached.

- Getter: with the three `Once` words set to complete, bytes 1 to 3 return the three statics.
  Byte 0 reaches slot `0x64df6b8` with `(0x7de6a6, 13 << 1 | 1)`, which is `invalid chain`.
- Sets: each initializer builds a one-leaf set of four keys, in ascending order. They equal the
  constants in `home_node.rs` and `l1-shared/src/chain_ext.rs`.
- Collector: 99 cases. For each chain there is one case without profiles. Each of the 16
  subsets of the four keys then gets distinct IPv4 values (`10.chain.mask.n`) and one shared
  value (`10.chain.0.7`). Every non-empty case also holds three outsider profiles, with
  values in `203.0.113.0/24`: all-zero, all-`0xff`, and the second key with its last bit
  flipped. Each case runs over four map forms with the same profiles: a ring with head 0, a
  wrapped ring (`head = len - 1`, `cap = len + 2`), a one-leaf tree and a two-level tree. The empty
  case uses `(0, 8, 0, 0)` and a null tree root. All forms agree in every case. The result
  is in ascending-key order, and the allocation sizes are `[16]` or none. The results are
  stored in [`cases.jsonl`](cases.jsonl).

## Inferences

1. `B` is the state whose `+0xb9a` byte
   [`node115-abci/src/state.rs`](../../../src/node115-abci/src/state.rs) calls the Locus `chn` byte,
   and `B+0xd88` is the stake payload `C` of
   [computed IPs](../RE-012-node115-gossip-computed-ips/README.md). That packet reads the same map at
   `C+0xd0`: 112-byte ring rows with the value at `+0x18`, or tree values of 88 bytes, with the IPv4
   at value `+0x38`. The layouts match; the pointer identity is not traced here.
2. The chain bytes are `Local = 0`, `Sandbox = 1`, `Testnet = 2`, `Mainnet = 3`, as RE-015 infers.

## Model comparison

`home_node.rs` now has `validator_node_ips(chain, ip)`. It walks `chain_keys(chain)`, which are
the same four sorted constants that `HomeNodeState::main_keys` uses, with
`filter_map(ip).collect()`. Rust 1.95.0 gives the same capacities: `Vec::new()` without a hit,
and `max(4, lower bound + 1) = 4` at the first hit. `ip` stands for the profile map lookup, so the
model does not fix a ring or tree form.

[`validator_node_ips.rs`](../../../src/node-runtime/tests/validator_node_ips.rs) replays all 99
cases. For each it checks the IPv4 values, the capacity, and the order in which keys are queried:
each of the four keys once, ascending. A second test checks that `Local` panics with
`invalid chain`. The startup callers still take a caller-supplied vector; this change does not
wire the function into them.

[`model_controls.py`](model_controls.py) applies four mutations to `validator_node_ips`, one at a
time, and restores the source each time: keys walked in descending order, the result shrunk to its
length, capacity 4 reserved before the walk, and repeated addresses dropped. Each one makes the
replay fail, and the `Local` test still passes.

## Corruption controls

`verify.py` reruns its checks on 14 mutated copies of the image. Eleven are rejected by static
checks: a fourth call (the call at `0x2add88f` retargeted to the collector), a relocation addend
set to the collector, a value read at `+0x3c`, a first allocation of `0x20`, the payload captured
at iterator `+0x40`, ring stride `0x78`, the validator arm reading `+0xb9b`, `UseLocal` capturing
`+0xd80`, the local restore reading `+0xb9b`, the getter slot redirected, and iterator key stride 12.
Three are rejected only by the replay: `cmovl` in the ring search, one changed byte in the first
Mainnet key, and later tree values at stride `0x60`. Each must fail the check it names.

## Reproduce

```
python3 research/work-items/RE-012-node115-validator-ip-collector/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test validator_node_ips
cargo +1.95.0 test --locked --offline --release --manifest-path src/node-runtime/Cargo.toml --test validator_node_ips
CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-validator-ip-collector/model_controls.py
(cd research/work-items/RE-012-node115-validator-ip-collector && sha256sum -c MANIFEST.sha256)
```

These need Python 3 with capstone 5 and numpy, and Rust 1.95.0, and they run offline. `verify.py --write`
regenerates `cases.jsonl`; without it, the file must match. [validation.txt](validation.txt)
records the runs.

## Results and limitations

- `verify.py`: all observations hold, the reference scan finds the three calls and nothing else, 99
  of 99 cases agree across four map forms, and 14 of 14 corruption controls are rejected.
- Tests: the replay and the `Local` panic pass in debug and release. The `home_node` (5),
  `nv_execution` (11), `startup_root_entries` (4) and library (19) tests still pass.
- Model controls: 4 of 4 mutations fail the replay, and the source is restored.
- Only linear ranges are decoded, and the interpreted inputs are synthetic. Ring rows hold only
  the key and the IPv4. The growth path and allocation failure are not interpreted.
- No progress gate is requested. This is behavior evidence for a function that is not compared
  byte for byte.

Next question: where do `UseLocal`'s `rbp` (FDE `0x2b41b70..0x2b43283`) and the local restore's
`[[rsp]+0xe0]` come from, and where does the local restore keep the result? And which state
accessor should the startup callers pass as `ip`, so that `prepare` and `resolve_join` receive
`validator_node_ips`?
