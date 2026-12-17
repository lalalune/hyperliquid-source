# RE-004: machine replay of the #115 spot quantity event `0x2d301b0` and the batch clock against the crate models

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: first published at base `2fb1da489f9ce6792f389132caeb988a53bf8adc`
  (`6e6da3bab`); this revision is based on `1d7c1c8d6`. No reference source. The
  revision changes `QuantityContinuation`/`schedule_quantities` for the converted route
  and adds a test, two vector columns and controls.
- Claim status: observation for the FDE extents, LSDA rows, anchors, call edges, slot
  relocations, Location records and every interpreted result. Role names (ring, tree,
  amount, fixed, bypass, status text) and units are inferences. Open items are listed
  under Results.
- Scope included: interpretation of `0x2d301b0` from its entry. Every
  non-panicking route runs to its `ret`, and the Display-error route runs to its
  panic call. That is 322 of 348 instructions and 1,559 of 1,662 bytes. The only
  uninterpreted bytes are `ud2` at `0x2d307c7` and the LSDA landing pads
  `[0x2d307c9, 0x2d3082e)` (103 bytes).
  - `0x24cd630` is run from its own bytes.
  - The clock block `[0x2d36d3d, 0x2d36ddf)` of `0x2d36860` is interpreted.
  - Replays go through `SideTwoStore::event_quantities` and `schedule_quantities`
    (and through them `accumulate_side_two`, `side_two_position`,
    `SideTwoStore::selected` and `remove_quantity`), and through
    `indexed::batch_output` (`timestamp_ms`).
- Scope excluded:
  - The bodies behind the stubs:
    - `0x2dba200` and `0x2423d30`;
    - the text producers: formatter `0x41c9b70` (slot `0x64e80f0`) and `0x25f77a0`;
    - diagnostic `0x4524e40`, continuation `0x2d30eb0` and converter `0x2a81550`;
    - grow `0x5962310` (slot `0x64e4f88`) and `memcpy` (slot `0x64df508`);
    - the removal `0x2d2d020`, the error drop `0x2df6730` and the panic slot
      `0x64df6a0`.
  - Unwinding.
  - Conversion itself, which `../RE-004-node115-spot-twap-view-units` covers.
  - The text content, real store contents and duplicate ring keys.
  - `advance_side_two`, `dispatch_quantities`, the removal's own semantics, and every
    progress gate.

## Correction (review of `6e6da3bab`, round 1)

The first version said "whole-function interpretation" and "stubs return normally".
Both were wrong. The converter and `0x2d30eb0` stubs stopped the run, so three ranges
were never executed:

- `[0x2d3047e, 0x2d3062e)`, 432 bytes: the converter continuation;
- `[0x2d307a2, 0x2d3082e)`, 140 bytes: the panic and landing pads;
- `[0x2d30431, 0x2d30436)`: the jump after `0x2d30eb0`.

Measured with `Machine.seen` over the original seed-3908 cases, the run covered 248 of
348 instructions and 1,085 of 1,662 bytes; this was reproduced before the fix. The
unexecuted continuation does change the store. After the converter returns, #115:

- appends a 712-byte tag-4 record to the vector at argument six;
- calls `0x2d2d020` with (owner, account, key) at `0x2d305ab`.

The crate mapped `Converted` to `QuantityContinuation::NoAction` and had no
counterpart to this removal.

This revision makes every stub return except the panic stub. It interprets the
continuation, the record push, the vector grow, the removal call, the error drop and
the panic path. The only gap left is the unwind-only range above. `schedule_quantities`
now maps `Converted` to `ConvertedRemoval(remove_quantity(key))`, and
`converted_route_removes_like_machine_replay` checks the mapping against the vectors.

The original vector columns 1–14 are unchanged, byte for byte. The original evidence
stays in Git history at `6e6da3bab`.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data. Observed versions:
Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-event-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and both vector files
cargo +1.95.0 test --offline --locked --manifest-path $c --test event_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test event_vectors
python3 -B $p/controls.py         # eleven planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 8 s and is deterministic (seed 3908). Tail inputs come from
their own generator (seed 3911), so the original cases are unchanged.

Before interpreting, it checks:

- the input digest and 10 exact FDE extents;
- 57 byte anchors, 8 direct-call destinations and 6 RIP-relative slot calls;
- 4 RELATIVE slots and the `memcpy` `R_X86_64_GLOB_DAT` slot;
- 5 Location records and the panic message;
- the LSDA call-site table;
- that no branch before `0x2d307c9` targets the landing range;
- that nothing on the path `[0x2d36a51, 0x2d36b2d)` writes RBX.

`offline.log` holds the observed output.

## Evidence

Coordinates are ELF virtual addresses. `records.json` lists each FDE with its SHA-256.

| Function | Extent | Role in the replay |
|---|---|---|
| `0x2d301b0` | `[0x2d301b0, 0x2d3082e)` | interpreted from the entry; LSDA at `0x27af30` |
| `0x24cd630` | `[0x24cd630, 0x24cd74b)` | VecDeque search, interpreted |
| `0x2d36860` | `[0x2d36860, 0x2d3764c)` | clock block `[0x2d36d3d, 0x2d36ddf)` interpreted |
| `0x2dba200`, `0x2423d30` | FDE starts | stubs; the second returns the store descriptor |
| `0x2d30eb0` | `[0x2d30eb0, 0x2d3152e)` | stub; returns, then `jmp 0x2d3062e` |
| `0x2a81550` | `[0x2a81550, 0x2a81a68)` | stub; writes a 120-byte output at `rsp+0x60` |
| `0x2d2d020` | `[0x2d2d020, 0x2d2d959)` | stub; writes result tag 0 or 1 at `rsp+0xe0` |
| `0x2df6730` | `[0x2df6730, 0x2df6918)` | stub; error drop |

Observed layouts, all read by the interpreted instructions:

- Store descriptor:
  - a first word other than `1<<63` selects the ring `{cap, ptr, head, len}`;
  - `1<<63` selects the tree `{root, height, len}` (`jno` at `0x2d30203`).
- Ring entries: 112 bytes, the key followed by the 104-byte value. A hit index is
  wrapped once against `cap` (`0x2d302a2`).
- Tree nodes:
  - keys at `+8`;
  - values at `+0x60`, stride 104;
  - `len` at `+0x4da`;
  - edges at `+0x4e0`.
- Event: tag u16 at `+0`; word at `+8`; row pointer and count at `+0x10`/`+0x18`.
- Rows: stride 648, with key `+600`, amount `+608` and fixed `+616`.

The four overflow diagnostics pass Location records `0x642d228` and `0x64374f8`
(`l1/src/qtys/mod.rs:831:1`), and `0x642d3e0` and `0x6432f40` (`:833:1`), with
kind 0 in EDI.

Converter continuation `[0x2d3047e, 0x2d3062e)` (observation):

- The record is built at `rsp+0xe0` and is 712 bytes:

  | Bytes | Content |
  |---|---|
  | `+0x00` | qword 4 |
  | `+0x08..+0x80` | the converter output from `rsp+0x60` |
  | `+0x80..+0x98` | the text String (cap, ptr, len) |
  | `+0x98` | the key (R15) |
  | `+0xa0..+0xac` | the 12 bytes at context `+0x60` (the clock the batch block reads) |
  | `+0xac..+0xc0` | the 20 bytes at argument two (the account) |
  | `+0xc0..+0x2c8` | frame bytes `0x2d301b0` never writes |

- The text is `to_string` of event `+8` for tag 200. For other tags it is
  the output of `0x25f77a0(rsp+0xe0, event, 0)`.
- The vector at argument six is `{cap, ptr, len}`:
  - when `len == cap`, slot `0x64e4f88` (RELATIVE `0x5962310`) is called on it;
  - then `memcpy(ptr + 712*len, rsp+0xe0, 0x2c8)` runs and `len` becomes `len + 1`.
- Then `0x2d2d020(rsp+0xe0, owner, account, key)` is called. This is the same callee
  and argument triple as `0x2d32af0` at `0x2d32b38`.
- If the result dword is 1, the 0x70 bytes at result `+0x10` are copied to
  `rsp+0x60`, `0x2df6730` drops them, and the function returns. Otherwise it
  returns at once.

Display error (observation):

- If the tag-200 formatter returns AL ≠ 0, `0x2d307a2` calls slot `0x64df6a0`
  (`0x1680c30`) with:
  - message `0x616dd3`, length `0x37`: "a Display implementation returned an error
    unexpectedly";
  - `rsp+7`;
  - vtable `0x6451a00`;
  - Location `0x6451310` (`library/alloc/src/string.rs:2916:14`).
- `0x2d307c7` is `ud2`.

LSDA call sites route the formatter, converter, grow and panic calls to landing pads
`0x2d30804`, `0x2d307e1`, `0x2d307c9` and `0x2d30804`. Pad `0x2d307db` (action 1)
covers the record drop `0x242b530` inside pad `0x2d307c9`. The memcpy, removal and
drop calls have no landing pad.

Inference: `0x2d32af0` appends a record at `0x2d32d53` with the same layout, except
that its `+0x80` field is the caller's argument four, which the crate's `TerminalEntry`
writes as `(1<<63)+2`. `+0x80` is therefore an enum whose dataful variant is a String.

## Implementation and comparison

Event replay. There are 2,048 cases, alternating ring and tree.

- Rings use capacities n..n+3, including 0, with every head position, so
  199 hits sit on the wrapped half.
- Trees have heights 0–2 (hits: 258, 309, 157), an empty-root leaf and a null root.
- Keys form increasing progressions that cross 2^63, which exercises unsigned
  order. Lookups hit, fall between keys or fall outside the range.
- Tags: 200, 418, and others including 0x1c8, 0x1a3 and 0xffff.
- Words: nonnegative, `1<<63 | k` with k up to 255, and random negative values.
- Rows: 0–8, with mismatched keys, amount equal to fixed, and words near u64::MAX.
- The output vector starts with 0–3 records and is full (`len == cap`) in about 30%
  of cases. The removal result tag is 0 or 1.

Routes observed:

| Store | missing | bypass | accumulate | convert |
|---|---:|---:|---:|---:|
| ring | 354 | 215 | 294 | 161 |
| tree | 300 | 213 | 339 | 172 |

Each case checks that:

- the native route, the selected entry's +48/+56 words and the diagnostic count
  (1,593 calls) equal an independent Python reading;
- every other entry and every other byte of the selected value are unchanged after
  `0x2d301b0` returns. The removal's store effect belongs to the stubbed `0x2d2d020`;
- the converter receives the selected value and `context+0x90`, and `0x2d30eb0`
  receives the five original arguments and then returns;
- the call sequence after the lookup equals the disassembly reading in `spec_calls`.
  Over all cases the calls are:
  - `next`: 1,061;
  - `convert`, `push` and `remove`: 333 each;
  - `grow`: 108;
  - `drop`: 165;
- the pushed record equals the layout above, byte for byte (including the
  unwritten tail), and earlier records are unchanged.

Separately, all 72 tag-200 conversions rerun with a failing formatter. Each reaches
the panic with the expected arguments, calls nothing else, and changes neither the
store nor the vector.

`tests/event_vectors.rs` replays all 2,048 vectors:

- through `SideTwoStore::event_quantities`, comparing the route, the post words and
  every stored value. For `convert` it also compares the payload with
  `side_two_scalars` of the native converter input;
- through `schedule_quantities`, requiring `ConvertedRemoval` exactly where the
  native `calls` column contains `remove`. Each such case must remove the unchanged
  selected value and drop its key.

Clock replay. There are 2,048 inputs: 20 years × 8 ordinals at the extremes,
plus random words, with seconds and nanoseconds at u32 extremes.
`tests/event_vectors.rs` compares `batch_output(...).timestamp_ms` with each
interpreted RSI.

Negative controls (all must change something; all did):

- one-byte patches of the native bytes:
  - mask bit 0 (changes 3 cases);
  - `cmovs`→`cmovns` (130);
  - `ja`→`jae` (197);
  - row-key `jne`→`je` (130);
  - ring `cmovae`→`cmovb` (313);
  - destination saturation `cmovae`→`cmovb` (232);
  - grow test `jne`→`je` (333);
  - error-drop test `jne`→`je` (168);
  - record tag 4→5 (333);
  - clock `cmovg`→`cmovne` (1,078);
  - `sar 0xd`→`sar 0xc` (986);
- Python spec mutants: 32-bit BT index, dropped sign test, inclusive predicate,
  per-row predicate, wrapping sums, ignored row key, and three clock variants;
- `controls.py` plants eleven wrong rules in a scratch copy of the crate. One of them
  maps `Converted` back to `NoAction`. Each is rejected and the unmodified copy
  passes;
- `corrupted_expectations_are_rejected` perturbs the expectations of every route.

The packets that compile `schedule_quantities` or `process_quantities` were re-run
under `quantity-schedule`, `terminal-entry`, `terminal-index`, `tree-demotion`,
`quantity-dispatch`, `quantity-removal`, `account-upsert`, `initial-queue` and
`entry-append`. All passed. Their outputs differ from the committed logs only in
source hashes, anonymous symbol labels and cargo progress lines.

## Results and limitations

- 2,048/2,048 event vectors and 2,048/2,048 clock vectors match the interpreted
  #115 bytes. No divergence was found in the following, and now in the route that
  requests removal:
  - `event_quantities` and `accumulate_side_two`;
  - the ring/tree selection;
  - the tag-200 gate (64-bit BT of mask `0x7fc02f9`; index 2 for nonnegative words);
  - `timestamp_ms`.
- Fixed divergence: after a conversion, #115 removes the key through `0x2d2d020`,
  and the crate now does the same through `remove_quantity`.
- Observation: the 400-year branch `0x2d36d4f..0x2d36d71` never reaches the
  output. Every nonpositive year is at least 719,018 days before 1970, which u32
  seconds cannot offset, so all 1,020 such inputs clamp to 0.
- Limits:
  - The removal body `0x2d2d020` is stubbed, so its effect in the crate is the
    `remove_side_two`/`remove_quantity` model under that model's assumptions (first
    store exhausted, account resolved).
  - The crate does not model the tag-4 record or the text, and
    `process_quantities` returns no entry for the converted route.
  - Converter output, text and vector growth are stub values. Ring keys are unique
    and sorted; with duplicates, the native std search (`0x24cd630`, which checks
    `back[0]` first) and the model's `VecDeque` may pick different matches.
- No compiled-code comparison and no gate requested.
- Next: interpret `0x2d2d020` from its entry on the converted route's arguments, and
  compare its ring and tree effects with `remove_quantity`.
