# RE-011 · #3922 · eth_call request poll 0x2d087e0

- Component ID: `evm-rpc` (RE-011, issue #3922), the `eth_call` method wrapper with Location
  `evm_rpc/src/evm_rpc.rs:94:1` (0x6452e68).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `c42fcaccaf`. The Rust harness is the MIT
  [jsonrpsee server glue](../RE-011-i3922-jsonrpsee-server-glue/README.md) harness. `verify.py`
  pins its Cargo.toml, Cargo.lock, main.rs, filler.rs and lib.rs by SHA-256. Only `src/lib.rs`
  is replaced, by [harness_lib.rs](harness_lib.rs), and that file changes one handler model body.
- Claim status: observation for the byte comparison, relocation destinations, LSDA rows and the
  route and handler tables. Inference for the coroutine-prefix reading of the handler-future
  layout. The `eth_call` handler body is a model.
- Scope included: the complete `.eh_frame` FDE `0x2d087e0..0x2d09986` (4,518 B, exclusive end).
  Scope excluded: the handler poll `0x2a2a0e0`, its drop `0x29ea680`, the outer drop `0x2dd6bd0`,
  and the parameter decoders, response encoder and drops it calls (their destinations are
  checked, their bodies are not compared here). The `eth_estimateGas` (`0x2d062f0`) and
  `eth_getLogs` (`0x2d06f90`) polls are also excluded.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.32, rustc and cargo
1.95.0 (59807616e), and the glue harness's locked crates in the cargo cache:

```sh
p=research/work-items/RE-011-i3922-call-request-poll
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B "$p/verify.py" --rebuild --control
```

`--rebuild` copies the pinned glue harness to a temporary directory under `work/`, substitutes
`harness_lib.rs` and builds it: release, opt-level 3, ThinLTO, overflow checks, 18 codegen units,
`-C save-temps`, `--target x86_64-unknown-linux-gnu`, `--offline --locked`. It reads the post-LTO
`app-*.rcgu.o` objects. `--control` builds the glue harness with its own `lib.rs`. `--write`
regenerated `bodies.bin` and `records.json` from the first build. The second build in
[offline.log](offline.log) used fresh target directories and reproduced them. The node is not
executed and nothing is fetched at verification time.

## Evidence

ELF virtual addresses, exclusive ends.

**Registration.** The method literal `eth_call` is at 0x459618. Its register_async_method future
table 0x6450a28 holds drop 0x2dd6bd0, size 0x88, alignment 8 and poll 0x2d087e0. The two
pointers are R_X86_64_RELATIVE addends in `.rela.dyn`. The poll references the async-fn
Locations 0x6452e68 (`evm_rpc.rs:94`) and 0x6450c08 (`jsonrpsee-core rpc_module.rs:634`).

**Parameter decoding.** Each callee is a relocation destination in `records.json`. Object
parameters go to 0x1d74100 (`serde_json::from_trait`) and positional ones to 0x2d10310 (`next`),
0x2d0f2e0 (`next_inner`) and 0x2d0f5a0 (`optional_next`). The failure names are `request` /
`TransactionRequest` (0x617d83, 0x617f17), `block_id` / `Option < BlockId >` (0x459c80, 0x617e94),
`state_overrides` / `Option < StateOverride >` (0x617ef0, 0x617eff) and `block_overrides` /
`Option < Box < BlockOverrides > >` (0x617ec0, 0x617ecf).

**Handler future.** At 0x2d08f95..0x2d090a9 the poll assembles the handler's unresumed future
at rsp+0x500, allocates 0x8b0 bytes, copies it and stores vtable 0x6445868. That table holds drop
0x29ea680, size 0x8b0, alignment 0x10 and poll 0x2a2a0e0 (the `eth_call` handler, an uncompared
core function). The poll then calls the handler through `[rax+0x18]` at 0x2d090c3. Offsets into
the future (the types are the harness arguments stored at the same offsets):

| Offset | Written value |
| --- | --- |
| +0x000..+0x1e0 | `TransactionRequest` (memcpy of 0x1e0 bytes) |
| +0x1e0..+0x840 | not written by the poll |
| +0x840..+0x868 | `Option<BlockId>`; tag byte at +0x840 (0x2d09059) |
| +0x868 | `&Server`: the `ArcInner` pointer at outer +0x60 plus 0x10 (0x2d09051) |
| +0x870..+0x898 | `Option<StateOverride>` |
| +0x898 | `Option<Box<BlockOverrides>>` (0x2d09061) |
| +0x8a0 | state byte 0, unresumed (0x2d09069) |

Inference: the 0x660 bytes between the request and the other arguments are coroutine-prefix
locals of the original handler, live across more than one suspension point. rustc places such
promoted locals in the prefix and sorts them with the request ahead of the eight-byte-group
arguments. The prefix ends at 0x8a1 and the 16-byte alignment rounds it to 0x8b0, so no variant
field follows it. Which original locals fill those 0x660 bytes is not determined.

## Implementation and comparison

The glue harness models the `eth_call` body with one suspension point, a `[u64; 203]` pad, an
8-byte array and a drop guard. That future is also 0x8b0 bytes, but the arguments follow the
request directly. In [harness_lib.rs](harness_lib.rs) the body keeps a `[u64; 204]` pad live
across two `pending().await` points and has no other local. rustc then promotes the pad into
the prefix, which reproduces the target offsets above. The rebuilt vtable also has size 0x8b0 and
alignment 16, and `verify.py` reads it from the object.

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| eth_call request poll (register_async_method closure) | 0x2d087e0..0x2d09986 | 4518 | 4163 | 96 | 38 | 0 |

- Fields: 22 PC32, 33 PLT32 and 41 GOTPCREL, four bytes each. Each is zero in the object, and
  only these fields are masked. The 51 symbols map one-to-one to 51 destinations. 62 fields use
  symbols that also occur in the glue packet's 19 windows, and their destinations agree.
- The rebuilt function is the only same-length `register_async_method` poll that qualifies. Its
  LSDA call-site rows equal the target's.
- The two builds agree. The 19 glue windows still qualify in the same build, with bodies
  byte-identical to the glue packet's `bodies.bin`.
- Control: the glue harness's own `lib.rs` gives a same-length poll that differs outside
  relocation fields in 19 bytes (`records.json` `control`). These are the argument stores at
  rsp+0x6e0..0x738 instead of rsp+0xd40..0xd98, and the state byte at rsp+0xda8 instead of
  rsp+0xda0.
- An exploratory variant, not replayed by `verify.py`, kept an eight-byte guard live across the
  second await only. That gave future size 0x8c0, frame 0xfa8 and 8 differing bytes, which is
  consistent with the rounding above.
- Corruption controls rejected (5/5): a flipped non-relocation byte, a short extent, a missing
  field, a swapped symbol and a missing LSDA row.

## Results and limitations

Metrics: 1 window, 4,518 B, 4,163 B raw-equal, 96 relocation fields, 0 non-relocation
differences. This is relocation-qualified, not raw-equal. With it, 33 of the 48 closure
functions have a registered window (62,638 of 145,280 B; before this packet 32 and 58,120 B).

Limits:

- Only this poll is compared. The handler model constrains only the future's size, alignment and
  argument offsets. Its body, the store, the reply type internals and the `Server` field types
  are the glue packet's models.
- Dependency versions and the codegen-unit partition are the glue packet's choices. They are
  reproduced, not independently established.
- No gate is requested. The evm-rpc identity gate stays open.

Next question: can the same harness give `eth_getLogs` 0x2d06f90 and `eth_estimateGas` 0x2d062f0?
The getLogs rebuild is 3,711 B against 3,706. Its future layout already matches (filter +0, self
+0x190, ext +0x198, state +0x790, size 0x798). The difference is one cleanup-tail merge after the
`Filter` drop: the target keeps the outer future in rbx and copies it to r14, while the rebuild
copies it through rax. The estimateGas rebuild is 3,337 B against 3,222. Its future (0x8a0 bytes:
request +0, `Option<BlockId>` +0x840, self +0x868, `Option<StateOverride>` +0x870, state +0x898)
has the same promoted-prefix shape, but a promoted `[u64; 204]` pad like the one above left the
rebuild at 3,337 B (exploratory, not replayed). The rebuild keeps 0x8000000000000002 in r14 and
frees the parameter string inline after `log_fail_parse_as_object`. The target jumps to a shared
tail at 0x2d06935 for that free.
