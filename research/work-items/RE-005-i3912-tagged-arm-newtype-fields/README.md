# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 7: arms with newtype fields (OutcomeDeploy, AuthorizeAqav2Role, StartFeeTrial)

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Earlier batches could not reproduce arms whose fields are inline `String`/`u64` values: the rebuild loaded the field before writing its key, the node after. What causes that, and can the still-unregistered arms of that shape be reproduced?

## Matched (newly registered)

| FDE VA range (end excl.) | Size | Relocs | Role |
| --- | ---: | ---: | --- |
| `0x44b91b0..0x44b9340` | 400 | 10 | `outcomeDeploy` payload `Serialize::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |
| `0x46d57a0..0x46d593e` | 414 | 13 | `authorizeAqav2Role` payload, same serializer shape, no LSDA |
| `0x36ab460..0x36ab64b` | 491 | 16 | `startFeeTrial` payload (in the `Action::serialize` codegen unit), no LSDA |

The overlap check at registration read only the top-level windows list, not the shards, and missed that 0x44b91b0 (400 B) was already registered as node115-alt-action-serialize-44b91b0 by RE-010-alt-action-serializers with the same built body. This packet credits 2 FDEs (0x46d57a0, 0x36ab460; 905 B) as newly registered; all three bodies were compared (1,305 B); every non-relocation byte is equal (1149/1149) and 39 relocations are verified (`offline.log`).

Update 2026-12-17 (RE-005-node115-reuse-callee-audit): the RE-010 window at 0x44b91b0 was a reuse of a body built for another copy whose callees differ (fde-size-differs) and was withdrawn. 0x44b91b0 is now registered from this packet own build (rebuilt.bin, records[0]; 360/360 non-relocation bytes, 10 relocations verified in offline.log). This replaces that registration and adds no bytes to the registered total.

Already registered elsewhere and only re-matched here as controls (not credited): the five `RE-010-alt-action-serializers` arms `0x44b4eb0` setReferrer, `0x46cb440` setDisplayName, `0x46cd3a0` registerReferrer, `0x46d3830` createSubAccount, `0x46ab490` cDeposit2, and the seven earlier #3912 functions in `CROSS_CHECK` of `verify.py`.

## Observations (node bytes)

- Each arm has a single direct caller in `Action::serialize` (`0x36b1600`): `0x36b3efc`, `0x36b16fe`, `0x36b3af1`. The caller literals are ("Action", "OutcomeDeploy", "type", "outcomeDeploy"), ("Action", "AuthorizeAqav2Role", "type", "authorizeAqav2Role") and ("Action", "StartFeeTrial", "type", "startFeeTrial").
- OutcomeDeploy: length 3, key `venue`, then a string ptr/len from `self+8`/`self+0x10`, then key `operation` and a call to `0x44bd0a0` with `self+0x18`. `0x44bd0a0` (2,146 B, not claimed) dispatches through a 13-entry jump table on a niche-encoded discriminant (dataful variant 8).
- AuthorizeAqav2Role: length 3, key `token` then `write_uint` (`0x3d517e0`) of `[self]`, key `role`, then the byte at `self+8` selects `"treasury"` (1) or `"technical"` (otherwise).
- StartFeeTrial: length 5, keys `perpAddBaseRate`, `perpCrossBaseRate`, `spotAddBaseRate`, `spotCrossBaseRate`, each followed by a string from `self+0x08/0x10`, `+0x20/0x28`, `+0x38/0x40`, `+0x50/0x58`.
- In all three the `self` pointer is spilled and each field is loaded after its key write. This is the pattern earlier batches could not reproduce.

## Harness finding (controlled rebuilds; inference about the node source)

- **Cause of the earlier mismatch.** rmp-serde 1.3.0 `Compound::serialize_field` is `#[inline]`, so each codegen unit gets an internal copy. With a plain `String` or `u64` field, LLVM ArgumentPromotion (an O3 pass) turns that copy's `&String`/`&u64` parameter into values loaded at the call site, so the field is loaded before the key write. The pass-by-pass IR of the rebuild (`-print-changed`) showed the promoted `%self.val` loads at the inlined call site from the first inliner run on. The negative control in `offline.log` gives 411, 414 (not qualified), 515, 292 and 304 B for the five arms with plain fields.
- **What matches.** Fields whose type is a newtype with a derived `Serialize` impl in another module (`outcome::Text(String)`, `outcome::Num(u64)`). That impl is a non-inline generic. It is placed in its own module's codegen unit and imported into the arm's unit only during ThinLTO, so the argument is not promoted. The node bytes are consistent with the node's field types being serialized the same way (a non-inline `Serialize` impl outside the arm's unit). The actual node type names are not recovered. A newtype is one source shape that produces these bytes; others (for example a type from another crate) may too.
- **Stand-ins (no wire-schema claim)**: `Text`, `Num`, the 13-variant `OutcomeOperation` (only its niche layout and out-of-line call matter), and the `Aqav2Role` variant order (`Technical` = 0, `Treasury` = 1, as the node compare requires). The serialized key strings and caller literals are node observations.

## Limitations

- Two FDEs credited (905 B); three compared (1,305 B), the 0x44b91b0 extent being already registered by RE-010. `rebuilt.bin` holds unlinked compiler section bytes; relocation fields are masked and their destinations verified separately (direct calls to FDE starts, `.rodata` literals). No linked raw identity is claimed. `0x44bd0a0` (the operation serializer) is not reproduced. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-l1stream` (`rustc 1.95.0`, sv1 lockfile, `-Copt-level=3`, ThinLTO). The two builds give identical bodies and relocations. Use a fresh `CARGO_TARGET_DIR`; the script requires exactly one rlib per dependency.

```bash
d=research/work-items/RE-005-i3912-tagged-arm-newtype-fields
bash "$d/build.sh" work/i3912/arms-newtype-fields-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-newtype-fields-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_newtype_fields_115.py
```

## Registry status (2026-12-17)

The 0x44b91b0 OutcomeDeploy extent is registered by RE-010-alt-action-serializers (commit 931325e41/98c1029d8, which landed alongside this packet). This packet therefore credits 2 windows (0x46d57a0, 0x36ab460; 905 B) in the registry; its 0x44b91b0 rebuild stays as an independent cross-check of the same bytes.
