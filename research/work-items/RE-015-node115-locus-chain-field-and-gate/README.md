# RE-015: the node #115 Locus `chn` decode paths and the `+0x72` gated-set gate

This packet closes two of the unknowns left open by
`RE-015-node115-chain-set-selectors`: the type identity of the struct whose chain byte lives at
state `+0xb9a`, and the type of the `+0x72` gate byte that selects the fifth address set
`0x64fdbb0`. It also records what the startup path does with the chain byte, citing the
cross-lane node-runtime packet rather than re-deriving it.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. Continues
  `RE-015-node115-chain-set-selectors` (the five statics and the 28 selector calls) and reuses the
  `Chain` name/tag mapping of `RE-015-chain-codec-115` and the Locus field-name order of
  `RE-008-locus-msgpack-fields-115` without re-deriving them.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
- Source commit / reference commit: repository `main` at packet time (see `MANIFEST.sha256`). No
  inferred reference source was read or copied. No #94 material is used.
- Claim status: **observation** — FDE extents, decoded instructions, RIP-relative targets, branch
  targets, control-flow reachability, relocations, landing pads and file-backed
  `.rodata`/`.data.rel.ro` bytes re-derived by `verify.py`. **inference** — the serde roles (`visit_seq`, `invalid_length`, `invalid_type`), the
  "poll future" labels, and the identification of the `+0x72`/`+0x70` byte as an `enum Chain`
  discriminant. **unknown** — see the final section; in particular whether the startup expected
  byte or the state `+0xb9a` byte ultimately derives from the `--chain` CLI value.
- Scope included: the whole byte-payload Locus sequence visitor FDE `0x2fc21d0..0x2fc35b6` (entry,
  element 0, element 5 and the final assembly, as a control-flow graph with its 13 landing pads);
  its two element decoders `0x421da60` (element 0) and `0x467f840` (element 5, `enum Chain`
  Expected) and their error constructor `0x3046740`; in the MessagePack Locus decoder
  `0x332c430..0x333208d`, the raw-byte block that calls `0x2fc21d0`, both `chn` decode sites and
  stores, and the two `0xba0`-byte copies; the two node-run poll future FDEs `0x2aeaef0..0x2af0654`
  and `0x2cb6500..0x2cbbbdf` on the gate path. Excluded: the other Locus elements' decoders, the
  body of the live `chn` decoder `0x2f35c20`, the callers of `0x332c430`, the full bodies of the
  poll futures, and the source of the `+0x70`/expected bytes (left to the node-runtime lane). No
  progress gate is requested.

## Reproduce

```sh
python3 research/work-items/RE-015-node115-locus-chain-field-and-gate/verify.py
python3 research/work-items/RE-015-node115-locus-chain-field-and-gate/verify.py --write  # regenerate records.json
(cd research/work-items/RE-015-node115-locus-chain-field-and-gate && sha256sum -c MANIFEST.sha256)
(cd src/l1-shared && cargo +1.95.0 test --offline --locked)
```

`verify.py` authenticates the full SHA-256 before it parses anything, reads only the captured file,
and never executes or emulates it. It uses `tools/elf_index.py` for sections,
`tools/fde_extents.py` for FDE extents and the `.eh_frame` LSDA pointers, and
`tools/foundation_lsda_call_site.py` for landing pads, then decodes the relevant FDEs with
Capstone. Reachability claims use an instruction-level control-flow graph per FDE: direct branch
edges, jump tables resolved from their `lea`/`movsxd`/`add`/`jmp` pattern (entries read while they
land on an instruction start inside the FDE, which can only add edges), and the function entry plus
every LSDA landing pad as roots. Calls fall through, except in the one dominance check below, where
a call whose callee body has no `ret`, no indirect jump and no jump out of its FDE loses its
fall-through edge. All 57 checks pass on the authenticated image, and a 58th requires the
committed `records.json` to equal the records regenerated from the image (`--write` rewrites it).
`records.json` lists, per poll body, the gate `cmp` bytes, operand and immediate, the following
branch mnemonic, bytes and target, the derived `set_read_when`, the gated and cold blocks, the set
loads, the state-0 table and arm, and the binary-wide census.

`verify.py` then runs the same checks on seven mutated in-memory copies of the image (the digest
gate applies only to the file read; the copies reuse its section, FDE, LSDA and relocation tables)
and requires each to fail the named check: M1 replaces the `jne` after the gate `cmp` with `nop`s
(`gate.0x2aeaef0.polarity`); M2 changes the gate immediate 3 to 2 (`gate.0x2aeaef0.cmp3`); M3
points dispatch-table entry 0 at the state-3 arm (`gate.0x2aeaef0.state0_copy`); M4 inverts the
`jne` into `je` (`gate.0x2aeaef0.polarity`); M5 retargets an unrelated RIP-relative load in
`0x467f840` at `0x64fdbb0` (`census.window`); M6 redirects a `jmp` elsewhere in `0x2aeaef0` into
the gated block (`gate.0x2aeaef0.sole_entry`); M7 replaces the `invalid_length(0)` call in
`0x2fc21d0` with a jump to the Locus final assembly (`locus_seq.final_needs_elem0_success`). All 7
are caught. A run takes about 12 s.

## Observations (binary facts)

### 1. `0x2fc21d0` never yields a Locus; the live `chn` decode is inside `0x332c430`

Correction (review of commit `4d133a1b7`): the first version of this packet called `0x2fc21d0` the
sequence path that builds `Locus` and said the restored state's `+0xb9a` comes from it. That is
wrong. `0x2fc21d0` is a `struct Locus with 16 elements` visitor that can only return an error.

- **Where it is called.** FDE `[0x2fc21d0, 0x2fc35b6)` loads the Expected record `0x6464530`
  (relocated to `0x794eba`, length 29, `struct Locus with 16 elements`) at `0x2fc2201`. A
  binary-wide `E8`/`E9` census finds exactly one call, `0x332dd91` in `0x332c430`, and no RELATIVE
  relocation names it. That call is in a raw-byte block: `0x332dd35` `movzx eax, word ptr [rsi]`,
  `0x332dd38` `rol ax, 8` (a big-endian u16 length), a bounds check (`sub rcx, rax; jb`), then
  `[rsp+0x1c70] = start`, `[rsp+0x1c78] = start + len`, `[rsp+0x1c80] = 0` and
  `call 0x2fc21d0(rdi = out, rsi = rsp+0x1c70)`. Inside `0x2fc21d0` each element read takes one
  byte through that `{cursor, end, count}` triple (`0x2fc2248`, `0x2fc2869`).
- **Every path is an error.** An empty payload exits at `0x2fc2201` with `invalid_length(0, ..)`
  (`xor esi, esi; call 0x2f7fe90`). Otherwise element 0's byte goes to `0x421da60` and element 5's
  (`chn`) byte to `0x467f840`. Both decoders are straight-line (no branch, one call to `0x3046740`):
  they store `Unexpected` tag 1 (`Unsigned`) with the zero-extended byte, pair it with an Expected
  vtable (`0x64834f8`; `0x6491330`, whose `+0x18` slot `0x46ddb50` writes the 10 bytes
  `enum Chain`) and pass the template at `0x44f07a` (`invalid type: `, `, expected `). The error
  constructor `0x3046740` keeps `rbx = rdi` and every path to its only `ret` passes
  `0x30467bd: mov byte ptr [rbx], 6`; its other exit is the no-return slot `0x64df498` at the FDE
  tail. `0x421da60` then writes `mov qword ptr [rbx], 2`, which `0x2fc2289 cmp r13, 2` treats as
  failure (the success edge is the taken `jne 0x2fc22d0`); `0x467f840` returns the tag-6 result,
  which `0x2fc2891 cmp al, 9` / `0x2fc2893 jne 0x2fc2980` treats as failure.
- **The `+0xb9a` store never runs.** The final assembly `0x2fc302f..0x2fc32b3` (102 instructions,
  including `0x2fc32ad mov byte ptr [rbx + 0xb9a], al`) is reachable in the graph, but becomes
  unreachable from the entry and all 13 landing pads when either element 0's success edge
  (`0x2fc228d -> 0x2fc22d0`) or element 5's (`0x2fc2893 -> 0x2fc2899`) is removed. Neither edge
  can be taken, so `0x2fc21d0` returns an error for every input. The element-5 index is still
  readable from its empty-sequence exit (`0x2fc2939`, `mov esi, 5`), and the dead store still uses
  displacement `+0xb9a`, so the layout reading `chn` at `+0xb9a` stands.
- **The live decoder.** In `0x332c430` (`0x332c430..0x333208d`) `chn` is decoded by `0x2f35c20` at
  two sites. The named-map arm (`0x332d17f cmp byte ptr [rsp+0xf], 4` already-seen test,
  `0x332d195 call 0x2f35c20`, `0x332d1aa` saves the result byte at `[rsp+0xf]`) is stored by
  `0x3330c39`/`0x3330c3e` (`mov byte ptr [rsp + 0x280a], al`). The positional element 5
  (`0x332f373 call 0x2f35c20`, `0x332f380 movzx r14d, byte ptr [rsp + 0x601]`, `cmp r14b, 4; je`
  to the `invalid_length(5)` block at `0x332f30c`) is stored by `0x3331687`
  (`mov byte ptr [rsp + 0x280a], r14b`): `0x332f380` dominates `0x3331687` once the 15 calls into
  bodies that cannot return lose their fall-through, and none of the 354 instructions on paths
  between them writes `r14`. `0x280a - 0x1c70 = 0xb9a`, so both stores write `chn` into the stack
  Locus at `rsp+0x1c70`. The positional path copies it with `memcpy(rsp+0xc70, rsp+0x1c70, 0xba0)`
  at `0x333170b`; both paths reach `memcpy(rbx, rsi, 0xba0)` at `0x332e02a` (`rsi = rsp+0x1c70` at
  `0x332e01a`, or `rsp+0xc70` at `0x3331727` then `jmp 0x332e022`). Slot `0x64df508` is the
  `memcpy` GLOB_DAT relocation. The named-map path was already published by
  `RE-017-node115-replay-restored-chain` (field call `0x332d195`, store `0x3330c3e`, output copy
  `0x332e02a`); the positional element-5 store is added here.

### 2. The `+0x72` gate byte is a `Chain` discriminant copied from `+0x70`

- In both node-run poll futures `0x2aeaef0..0x2af0654` and `0x2cb6500..0x2cbbbdf`, the initial
  dispatch arm copies the future's byte `+0x70` to `+0x72`:
  `movzx eax, byte [rbx+0x70]` (`0x2aeaf5e` / `0x2cb656e`) then
  `mov byte [rbx+0x72], al` (`0x2aeaf62` / `0x2cb6572`).
- **State 0 makes the copy.** Each body keeps `rbx = rdi` and dispatches on the byte `[rdi+0x71]`
  through a rel32 table (`0x6041ec` / `0x60bb44`). Entry 0 of each table is the copy arm above
  (`0x2aeaf5e` / `0x2cb656e`).
- **Polarity.** The gate is `cmp byte ptr [rbx + 0x72], 3` (bytes `80 7b 72 03`, `0x2aeb90a` /
  `0x2cb6f2a`), immediately followed by `jne` rel32 (`0f 85`, to `0x2aebaae` / `0x2cb70ce`). The
  fall-through block G (`[0x2aeb914, 0x2aeb958)` / `[0x2cb6f34, 0x2cb6f78)`) loads the `Once` state
  `0x64fdbc8` and the set words `0x64fdbb0`, `0x64fdbb8` and `0x64fdbc0`; the `jne` target lies
  outside G. So the set is read only when the byte equals 3.
- **No other way in.** When the `Once` state is non-zero, G branches to a cold block K
  (`[0x2aee7a9, 0x2aee7fa)` / `[0x2cb9d0e, 0x2cb9d5f)`). K captures `&0x64fdbb0` and `&0x64fdbc8`
  with `lea`, calls the `Once` slow path through slot `0x64df9f0` and jumps back into G. The
  instruction before K is an unconditional transfer. In each body's graph (all direct edges, all
  resolved jump tables, entry plus 168 / 169 landing pads as roots) the only edge from outside G∪K
  into G∪K is the `jne` fall-through, and no root lies in G∪K.
- **No other reader.** A binary-wide census of RIP-relative operands that resolve into
  `[0x64fdbb0, 0x64fdbd0)` finds exactly 12, six per body, all inside G or K. Every candidate
  displacement is confirmed by decoding its FDE, and no RELATIVE relocation has an addend in that
  window. (Not covered: an access that reaches the window through a register based on a
  neighbouring symbol.)
- The byte is also spliced into a key as `(chain << 0x18) | 1` at `0x2aeb17c`, i.e. it is used as a
  full `0..3` discriminant, not a bool.

### 3. There IS a startup comparison of the state chain byte (cross-lane)

`RE-012-node115-startup-join-selection-exits` (node-runtime lane, commit `43e703fb2`) establishes
that the startup join helper `0x56467d0` builds a state through slot `0x64e73a0` → `0x3c13610` and
compares the built state's byte `+0xb9a` with an expected byte (`cmp byte [rax+0xb9a], r15b` at
`0x5646ba8`), returning result tag `0x43` on mismatch. `verify.py` here re-derives, for cross-check,
that this comparison's `rax` is the builder result and `r15b` is the helper's `ecx` argument. That
packet further binds the expected byte to gossip-future field `+0x959` (written at `0x2ad8679`
inside `0x2ad7140`). This packet does not re-derive those; it cites them.

## Inferences

- `0x332c430` is the derived `Locus` deserializer monomorphized for a MessagePack reader, with the
  map (`visit_map`) and array (`visit_seq`) forms inlined. The raw-byte block that calls `0x2fc21d0`
  matches a binary (`bin 16`) payload presented to the visitor as a sequence of `u8` (for example
  serde's `SeqDeserializer` over a byte iterator); `0x2fc21d0` is `visit_seq` for that sequence.
  Each element arrives as a bare `u8`, so the derived decoders of non-integer fields (`ctx`, the
  `Chain` enum) can only report `invalid_type(Unexpected::Unsigned(b), ..)`; tag 6 is then the
  error variant of the reader's error type and 9 its `Ok` niche. These are serde/rmp-serde role
  inferences; the reachability result above does not depend on them.
- The `+0x72`/`+0x70` byte is an `enum Chain` discriminant: same `== 3` gate as the `chn` tag, same
  Mainnet-only set selected, and used as a `0..3` value. Tag `3 = Mainnet` per
  `RE-015-chain-codec-115`.

## Unknowns (left open / for other lanes)

- The source of the poll future's `+0x70` byte (where the running node's chain comes from) is not
  traced here.
- Whether the startup expected byte (`+0x959`) or the restored state's `+0xb9a` byte derives from
  the `--chain` CLI value at config `+0x90` is **not established**. A partial trace of `+0x959`
  (`0x2ad8679` ← `cl` ← stack `+0x30`, fed by gossip-future fields `+0x962`/`+0x3aa` that ultimately
  read peer-greeting-region bytes at `+0x57`/`+0x7a`) did **not** reach config `+0x90`; it stays in
  the gossip future's own state. The `--chain` path (`0x564ccf7` look-up, `0x564df90` validator,
  store of `0/1/2/3` to config `+0x90` per `RE-012-cli-config-115`) is a distinct field. A decoded
  Locus gets its `+0xb9a` byte from `0x2f35c20` inside `0x332c430` (observation 1), not from
  `0x2fc21d0` and not from a direct store of config `+0x90`; which callers of `0x332c430` feed the
  state that `0x56467d0` builds is not traced here. Tracing the writer of `+0x959` (peer response
  vs. local config) is the next node-runtime step.

## Implementation and comparison

**Record-driven test (review finding 3).** The first version typed the Mainnet-only expectation
into the Rust test by hand. `src/l1-shared/tests/chain_selectors.rs` now includes this packet's
`records.json`: `gated_selector_matches_the_binary_derived_gate_records` reads each body's
`cmp_imm` and `branch` and requires `gated_tag3_addresses` to fire for exactly the tags on which
the native body reads `0x64fdbb0` (`jne`: tag equal to the immediate; `je`: tag different), for all
four tags. `gate_record_comparison_rejects_an_inverted_or_shifted_gate` is the negative control: a
record with the branch inverted to `je`, or with the immediate changed to 2 or 0, must not match the
model. 7 selector tests pass (`cargo +1.95.0 test --offline --locked`, l1-shared: 5 adversarial,
7 selector, 9 integration and 3 nonce-ring tests).

`src/l1-shared/src/chain_ext.rs` previously declared `GATED_TAG3_ADDRESSES` but offered no selector,
noting the gate byte's type was unestablished. With the gate established as a `Chain` discriminant,
this adds `gated_tag3_addresses(ChainKind) -> Option<&[Address; 5]>` and
`is_gated_tag3_address`, which return the gated set only for `Mainnet` (gate `== 3`) and `None`
otherwise — modelling the `+0x72`-gated read of `0x64fdbb0`. `src/l1-shared/tests/chain_selectors.rs`
adds `gated_tag3_selector_fires_only_for_mainnet`, checking the Mainnet-only firing, membership of
the gated extra key, and that the gated set is distinct from the tag-3 wrapper set. Independently
authored, MIT, std only.
