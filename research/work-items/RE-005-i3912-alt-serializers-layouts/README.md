# RE-005 · RE-010 `Action` serializer harness under other source layouts

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF
virtual addresses. The captured node was only read, never executed.

## Result

The RE-010 crate `src/node115-alt-trading-action-serialize` and its harness
`research/work-items/RE-010-alt-action-serializers/harness` are compiled with rustc 1.95.0 in 7 source
layouts. The packets `-u10` and `-u16` vary only the codegen-unit limit. Here the one source change is
where `vote_global::Token` is declared; `vote_global` re-exports it, so every path still names the same type. The
RE-010 `search()` runs unchanged on each build: bytes equal outside relocation fields, string literals and
jump tables equal at each operand, library generics of 128 bytes or more identified by code, and other
functions accepted only through an accepted caller.

**12 functions (10,501 bytes) are registered by no other packet.** They are relocation-qualified whole
`.text` FDEs. `offline.log` gives the per-function equal-in-place counts.

| Kind | Functions | Bytes | Registered as |
| --- | ---: | ---: | --- |
| `Serialize` of a payload type | 7 | 7,881 | `action-wire`, first-party |
| serde_json generic, no payload caller established | 5 | 2,620 | `foundation`, `dependency: vendored-crates` |

The payload rows are `ValidatorL1VoteAction` (2 x 2,249), `StartFeeTrialAction` (814), `CancelAction`
(780, 2 x 527) and `SetDisplayNameAction` (735). The generic rows are serde_json `serialize_newtype_variant`
(3 x 326, 2 x 821). As in RE-010, a library generic is credited to the payload only when an accepted payload
record calls it; here none does, so these count under `foundation` with the dependency tag.

The RE-010 callee audit (rule h, `reuse_withdrawn` in RE-010 `rebuild.py`, from
`RE-005-node115-reuse-callee-audit`) runs on the stored records. Five more `serialize_newtype_variant` copies
from heavy-2 (5 x 326) call other functions than their canonical copy. They stay in `comparison.json` and are not
registered. Two payload copies (`0x2912000`, `0x25e5dd0`) have the same names and keys as their canonical but
write to another serializer. As in RE-010 they are kept, and their label says so.

## Why the layout matters

rustc places an impl's code in the codegen unit of its self type's module and merges units smallest-first
down to the limit. When `Token::serialize` and `Unvalidated<T>::serialize` share a unit, LLVM promotes the
argument (250 B form) or inlines it; the target's 253 B pointer form needs them in separate units. Moving
`Token` changes which units merge, and therefore which callers keep which call/inline shape.

| Layout | `Token` in | Units | Features | First found here | Bytes |
| --- | --- | ---: | --- | ---: | ---: |
| heavy-2 | `token` (+ size filler) | 2 | | 8 (3 registered) | 2,608 |
| heavy-4 | `token` (+ size filler) | 4 | | 1 | 780 |
| heavy-5im | `token` (+ size filler) | 5 | inline-maps | 2 | 1,054 |
| heavy-13 | `token` (+ size filler) | 13 | | 1 | 814 |
| spot-3 | `deploy::spot_deploy` | 3 | | 2 | 1,642 |
| uo-2 | `user::user_outcome` | 2 | | 2 | 4,498 |
| uo-3 | `user::user_outcome` | 3 | | 1 | 735 |

`heavy` adds a module `token` with a generic size filler (`weight::<()>()`, called from each harness `main`).
It has no counterpart in the payload code. It only stands for the size of the target module that keeps
`Token` in a unit of its own, and none of its functions is registered. The ValidatorL1Vote and heavy-4
`CancelAction` finds come from action-wire-p03's layout sweep; this packet stores and reproduces them.

`offline.log` also shows the history. The first two builds ran on the RE-010 source before
0f0dcad246, which added `separate-unit` and `Unvalidated<TokenSpec>`. They found 35 functions, and 15 of
those are now registered by RE-010 itself. The current source was then built with 9 layouts; spot-6 and
user-3im added nothing first and were removed. A second clean build of the 7 remaining layouts reproduces
the stored records byte for byte.

Cargo hashes the absolute path of path dependencies into crate names, and rustc orders codegen units by them,
so every layout builds through its fixed symlink `/tmp/node115-re005-aw-layout-<name>`.

## Not claimed

- The audit compares copies only within this packet's records. A copy whose canonical body lives in another
  packet is checked there, not here.
- The filler code is not a reconstruction of anything in the target.

## Reproduce

    python3 research/work-items/RE-005-i3912-alt-serializers-layouts/rebuild.py            # replay, no build
    python3 research/work-items/RE-005-i3912-alt-serializers-layouts/rebuild.py --build work/x   # 7 builds
    python3 -m unittest tests/test_action_wire_i3912_alt_serializers_layouts_115.py

New code is MIT.
