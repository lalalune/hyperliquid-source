# RE-010 · Central action 90 `outcome_deploy` entry replay

Component `action-dispatch`; bounded question from #3924. The only target is
Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target evidence is static ELF/FDE/disassembly analysis. The target node was
not executed. The only executed code is independently built Rust test code.

**Status: negative code-generation result; `registered: false`.** Neither build
is relocation-qualified, no matched window is claimed, and no shared registry,
integration, or root implementation is changed by this packet.

## Scope and independent Rust

The complete central action-90 wrapper FDE is `0x2c15b40..0x2c16011` (1,233
bytes). Its outcome handler starts at `0x283c2d0`. This packet isolates the
single unresolved central entry; it does not revisit the already matched timed
or recording copies, action 24, action 11, or timed/recording placement
residuals.

`outcome_deploy.rs` independently expresses the established root semantics:

```rust
admit!(ex, user, match to_keys(select::<true>()) {
    Ok(set) => set,
    Err(e) => return ActionResultWrap::Err(e),
});
outcome_deploy(act, *user, ex)
```

The verifier replaces only the pinned MIT
`RE-010-node115-account-wrappers/main.rs` deploy root with this file in a
temporary source tree. Shared types, the hasher, admission macro, key helpers,
and opaque handler/check stand-ins remain harness inputs. Their bodies are not
claimed as reconstructions of the target callees, and no original-source
provenance is inferred.

Three independently executed Rust tests cover the ordinary handler-result path,
an original-user prior-key rejection, and an effective/aliased-user prior-key
rejection. These tests exercise the reconstruction only; target-grounded byte
and corruption controls are in the focused Python test.

## Static action and semantic binding

The central router FDE is `0x2bda7c0..0x2bdb225`. Action index 90 corresponds to
tag `0xe0`. Its jump-table entry at `0x60a068` contains relative value
`0x25d123b`; adding the table base `0x609f00` yields `0x2bdb13b`. The block loads
the handler arguments and makes the direct call at `0x2bdb14b` to `0x2c15b40`.
The other direct wrapper xref is outside this central-router claim.

Within the complete wrapper:

- offsets 605 and 611 materialize `ActionError::PriorKey` (`0x120`) and the
  `ActionResultWrap::Err` tag (`0x0f`) on the early return path;
- offset 637 writes singleton-key discriminant `5`, and the call at offset 656
  (relocation field 657) binds `insert_key` at `0x243d590`, establishing the
  already reconstructed `AuxKey::Outcome` selection;
- both admission checks require success word `0x1a2` (offsets 713 and 768);
- offsets 781–796 copy the original 20-byte user, offsets 802–818 place the
  hidden result pointer, original action pointer, copied-user pointer, and
  exchange pointer in `rdi`, `rsi`, `rdx`, and `rcx`, and offset 821 calls
  `0x283c2d0` (relocation field 822);
- target offsets 1080–1084 are `e9 26 fe ff ff`, a jump back to offset 611
  (`0x2c15da3`).

`disassembly.tsv` preserves the complete decoded FDE. `records.json` pins every
static anchor and all 17 relocation fields, including destination, kind,
addend, symbol, and dynamic-link resolution.

## Exact offline comparison and negative result

Both profiles use rustc 1.95.0, `-O`, overflow checks, 16 codegen units, and
ThinLTO with the locked harness dependencies. The experiment was restricted to
the one hypothesis suggested by the matched timed action-90 copy: add
`-Cllvm-args=-tail-dup-placement-threshold=0` to the central build.

| Profile | Equal non-relocation bytes | Relocations | Raw-equal bytes | Non-relocation residual offsets |
| --- | ---: | ---: | ---: | --- |
| ordinary ThinLTO | 1,160 / 1,165 | 17 / 17 bound | 1,164 / 1,233 | 1080, 1081, 1082, 1083, 1084 |
| tail-dup threshold 0 | 1,159 / 1,165 | 17 / 17 bound | 1,163 / 1,233 | 423, 424, 425, 426, 429, 430 |

The option does **not** reproduce the central body and removes no completion
gap. The baseline five-byte branch residual remains a separate negative result;
the alternative six-byte residual is also preserved, not hidden by relocation
masking. No further option permutation was attempted.

`baseline.hex`, `tail-dup-0.hex`, `records.json`, and `offline.log` are generated
from fresh offline builds. Reproduce and regenerate with:

```bash
python3 research/work-items/RE-010-node115-central-outcome-deploy-tail-dup/verify.py
python3 research/work-items/RE-010-node115-central-outcome-deploy-tail-dup/verify.py --write
python3 -m unittest tests.test_action_dispatch_central_outcome_deploy_115
```

The focused test checks the manifest and a fresh rebuild, and rejects
non-relocation opcode corruption, moved or changed relocation fields, a wrong
handler destination, changed key/router/handler semantics, and alteration of
either recorded residual. Because the result is negative, exact archived
comparison records—not merely a false `relocation_qualified` flag—are required.
