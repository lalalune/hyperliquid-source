# RE-010 #3912 · Reader comparisons: 0x20f00b0 and 0x46c6460

Component `action-wire`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node is read as data and
never run; nothing that is built is run. rustc 1.95.0, no added passes, no flags for code generation, no edited library.

## Same-build comparison at 0x20f00b0

The [three-unit result](../RE-010-node115-multisig-payload-20f00b0/README.md)
reproduced the reader and its cleanup order. This follow-up tests whether the
four-unit action harness can reproduce that result together with the
74-byte missing-field routine. The earlier failures below remain controls.

In the scratch crate, use the wrapped user model, retain a zero-size boxed
marker as in #53443 and take the address of Serde's specialized
`missing_field::<Action, serde_json::Error>` directly. Two clean builds under
`work/ms4/directfresh` and an incremental build under `work/ms3/base` gave
the [same comparison](multisig/matched.log). The complete 4,570-byte
unlinked reader equals the three-unit object, including all 101 relocation
slots. Its 4,166 fixed bytes and unwind agree with #115. The comparison
ignores trailing CFI padding and compares the LSDA. It maps only the
historical *reference keys* +4430 and +4448 to +4476 and +4494. No code
or exception handlers are rearranged.

The verifier follows symbols in the new objects before checking their bodies
against the saved helpers. It separately checks the replacement at 0x2bd6070.
**20 of 21** direct helper bodies agree outside relocation fields in this
build. The drop at 0x2c97a00 still compiles to 5,009 bytes against 4,192.
The previous wrapper with the same marker gives a matching parent but only
71 bytes at 0x2bd6070, rejected as `missing helper shape`. A build in the
shorter directory `work/ms4/replay20` produced no 4,570-byte candidate.
The build remains sensitive to its environment. These observations do not
identify the original crate layout or prove every helper or data target.

```sh
p=research/work-items/RE-010-node115-action-wire-open-readers/multisig
WRAPPED_USER=1 MATCH_READER=1 bash "$p/build.sh" work/ms4/directfresh
python3 -B "$p/matched.py" --objects work/ms4/directfresh/objects
```

## Original open candidates

**Neither original candidate is a match. No window is registered, no owner is changed and nothing here counts for a gate.** The packet keeps the
nearest compiled body of each, its true distance, and what was tried.

| Node function | Bytes, node / built | Bytes that differ outside the relocation fields | Unwind record |
| --- | --- | --- | --- |
| 0x20f00b0, reader of `MultiSigPayload` from buffered content | 4,570 / 4,570 | 70 of 4,166, from +4223 to +4497 | exception table differs, the rest is equal |
| 0x46c6460, JSON reader of the change of the gas auctions | 743 / 743 | 24 of 663, from +552 to +576 | equal |

Destinations of the relocation fields are not bound here; that is for a match. [results.json](results.json) has every offset.

## Evidence for the owner

- 0x20f00b0 is reached only from 0x2109050, a registered `action-wire` reader. Its texts name `MultiSigPayload` and the fields
  `multiSigUser`, `outerSigner` and `action`.
- 0x46c6460 passes the type name `GasAuctionChangeParams` (0x7db576, 22 bytes) with four field names to 0x3fd9320, which is registered under
  `action-wire`.

## What separates them, and the next step

**0x20f00b0.** All of the code is there; one cleanup pad (34 bytes: drop the unboxed `Action`, then leave) and the
`panic_in_cleanup` call behind it stand one place too early. In the node they follow the pad of the field loop. The registered copies
0x39b8f20 and 0x5707dd0 come from other unit layouts of the same harness. Built with [multisig/build.sh](multisig/build.sh) from
`src/node115-alt-trading-action-deserialize` as it is on main, serde_json 1.0.152 and [multisig/main.rs](multisig/main.rs), which adds readers
of a list of delayed actions as further users.

| Tried | Body |
| --- | --- |
| 4 units | this one |
| 3 units | none of this size |
| 4 units, `Action` in a module of its own (two forms) | none of this size |
| 4 units, serde_json 1.0.154, `multiSigUser` as `Unvalidated<Address>` | the same 70 bytes |

Next: layouts with 5 to 8, 16 and 24 units with this `main.rs`; or the second user of `Box<Action>`'s reader that the node has beside this copy.

**0x46c6460.** Only the last block differs: the node writes the result in the order tag, first word, +0x10 (16 bytes), +0x20; the build
writes +0x20, +0x10, tag, first word. Built with [gas/build.sh](gas/build.sh), 16 units.

| Tried | Body |
| --- | --- |
| 4, 8, 16, 64, 256 units; serde_json 1.0.152 and 1.0.154 | the same 24 bytes |
| parameters as plain integers, as transparent or `Copy` wrappers, in another field order, without `deny_unknown_fields` | the same 24 bytes |
| generic enum over the parameters; a second user; a type with `Drop` beside it | the same 24 bytes |
| enum with the variants in the other order | 760 bytes |
| enum built from another wire type | 824 bytes |
| hand-written visitor, three forms | 747, 760 and 792 bytes |

In the first copy of the same value, some blocks earlier, node and build agree. Next: a form in which the copy into the result is one
move of the whole value (LLVM splits such a copy in the node's order).

The variants come from single scratch builds that are not kept.

## Reproduce

```sh
P=research/work-items/RE-010-node115-action-wire-open-readers
bash $P/gas/build.sh work/gas-a; bash $P/multisig/build.sh work/ms-a      # about 20 seconds and 4 minutes
python3 -B $P/compare.py --objects gas=work/gas-a/objects multisig=work/ms-a/objects
python3 -B $P/compare.py --check
python3 -B -m unittest tests.test_action_wire_open_readers_115
```

[offline.log](offline.log) is the output on macOS arm64 for `x86_64-unknown-linux-gnu`; `gas` was built twice, `multisig` once with this script.
Type and field names other than those named by the node's texts are descriptive.

## #3912 follow-up on the two address decoders and cleanup order

The original comparisons above remain reproducible. The later
[gas auction packet](../RE-010-i3912-gas-auction-json-115/README.md) supersedes the gas result.
The multisig reader at `0x20f00b0` is still open. The two direct calls in the parent at
`0x2109050` are at `0x2109697` and `0x2109e11`.

**Address fields.** The plain model uses the same 323-byte helper four times. A scratch build
with only `multi_sig_user: Unvalidated<Address>` changed gives identical unlinked reader bytes,
relocation positions, kinds, addends and unwind record. The symbols behind the calls distinguish
the builds. The extra newtype is inferred from the calls and agrees with the
[MessagePack sibling](../RE-008-i3912-oid-global-set-readers/README.md). The source spelling is unknown.

| Field | Map and sequence operand offsets | #115 target | Compiled size |
| --- | --- | --- | ---: |
| outerSigner | +1267, +2258 | 0x2122e30 | 323 |
| multiSigUser | +1376, +1943 | 0x21224d0 | 237 |

The 237-byte function calls the 323-byte one through fields +46 and +74. The latter calls
the 540-byte string reader at `0x1fee910` through +90 and +164. All three bodies agree
outside their ELF fields. The CIE, CFI through the last non-padding instruction, personality,
range, LSDA and type entries agree using the parent packet's normalization.

**Cleanup.** In the object, [4418,4452) drops an unboxed Action on allocation failure and
includes the call to panic in cleanup. [4452,4498) restores field-loop state. In #115 the
ranges are [4464,4498) and [4418,4464) respectively. The comparison pairs instructions
without writing code. It checks the 837 instruction boundaries, branch opcodes, 105 direct
destinations, 15 switch arms and fallthrough across the boundaries. The call at +4446
cannot return. Its GOT slot resolves to `0x1680cab`. All 33 exception rows agree under the
same mapping, including the handlers or absence of handlers at all 57 calls. The three
changed rows are in [trace.log](multisig/trace.log). This explains the discrepancy.
The fixed-byte distance remains 70 and the original LSDA differs.

[bindings.json](multisig/bindings.json) records all 101 operand references in object order.
Helper IDs use the ELF symbol before any name normalization. [helpers.bin](multisig/helpers.bin)
holds the unlinked helper bytes. The comparison checks 25 byte references, five string lists and
one jump table. Of 21 directly referenced helpers present in the objects, 19 agree outside
relocations. The missing-field path `0x2bd6070` and Action drop `0x2c97a00` have different
lengths in this build. Eight data operands and seven external symbol references have only
operand-form checks. Other nested helper fields and data still require independent validation.
No identity or progress credit follows.

### Offline replay on Linux x86-64

Cargo includes paths in crate hashes and its codegen-unit partition can change. With a different
scratch directory we also observed a 4,124-byte wrapped reader. Use this fixed, initially absent
directory for each build. The script refuses an existing directory. The default still builds the
plain model. The newtype option edits only the scratch copy.

```sh
P=research/work-items/RE-010-node115-action-wire-open-readers/multisig
D=/tmp/hl-115-multisig-a
WRAPPED_USER=1 bash "$P/build.sh" "$D" && mv "$D" work/ms-wrapped
bash "$P/build.sh" "$D" && mv "$D" work/ms-flat
python3 -B "$P/trace.py" --objects work/ms-wrapped/objects --flat work/ms-flat/objects
python3 -B "$P/trace.py"
python3 -B -m unittest tests.test_i3912_multisig_cleanup_115 tests.test_action_wire_open_readers_115
```

## Missing Action helper at 0x2bd6070

The [follow-up](multisig/missing.py) resolves one of the two helper
differences above. In #115 the PC-relative call operands at 0x20f00b0
+2072 and 0x1f5ab90 +2592 both reach 0x2bd6070. The latter caller reads
DelayedAction. The reader's 71-byte compiled helper otherwise agrees
with the 74-byte target except for `mov rax, rbx` at +65, which returns
the output pointer in the expected register.

Taking the address of a scratch user of Serde's missing-field routine
specialized for Action and serde_json::Error produces the extra move.
Separate users of a signed action envelope or of DelayedAction and
Vec<Action> did not do so in the scratch builds. This is evidence for a
code-generation difference. The node's original crate layout and Rust
spelling are unknown.

Two clean builds reproduced the [74-byte object](multisig/missing.json).
All 62 fixed bytes and the unwind fields excluding CFI padding agree.
Its PC32 operands point to Display at 0x24a7c50 and the missing-field
format bytes at 0x4325c4. Its PLT32 call reaches Error::custom at 0x2e31fb0.
The reader itself refers to the same two compiled symbols and format bytes.
The verifier checks all of these links and requires every other helper
body and its recorded fields to stay unchanged from the wrapped-user
build. This gives 20 of 21 direct helper bodies equal outside fields.

No credit is added. The helper already has its own registered comparison.
The Action destructor at 0x2c97a00 still has a different size in this
build. The parent's 70 fixed bytes and LSDA remain different.

```sh
p=research/work-items/RE-010-node115-action-wire-open-readers/multisig
WRAPPED_USER=1 EXPOSE_MISSING=1 bash "$p/build.sh" work/ms-missing
python3 -B "$p/missing.py" --objects work/ms-missing/objects
python3 -B "$p/missing.py"
python3 -B -m unittest tests.test_i3912_multisig_cleanup_115
```
