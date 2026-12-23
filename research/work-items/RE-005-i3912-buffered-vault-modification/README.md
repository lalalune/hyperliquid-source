# RE-005 #3912 · Buffered VoteGlobalVaultModification reader 0x3a6f630

- Component: action-wire (the generic body is serde code, so the window carries `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

`RE-010-p15-trailing-stop-content-partial` left 0x3a6f630..0x3a71681 (8273 bytes) as a near miss of 2 bytes. The model gave the
optional strings `n` and `d` one type. What separates them?

## Result

Their types. In #115 the cleanup code tests the two optional strings in two different forms, which equal types never gave
in our builds. With `n: Option<UnvalidatedString>` (a string in the `UnvalidatedCollection` newtype that
the same model already uses for descriptions) and `d` unchanged, a ThinLTO build with 16 codegen units and
`-import-instr-limit=260` gives the target length. All 7617 bytes outside 164 four-byte relocation fields agree (7659 of 8273
raw), and CIE, CFI program and LSDA agree. Nothing is rewritten or filled in.

`control.log` is the same build with the old type: 8271 bytes.

## Observations

- `ContentDeserializer::deserialize_struct` with the expectation `struct VoteGlobalVaultModification with 9 elements`.
  FDE 0x12335ec, LSDA 0x2e5e8c. One direct call at 0x3b28870 in 0x3b28860, a registered `newtype_variant_seed`.
- Error methods are those of `rmp_serde::decode::Error`.
- Both strings are read by the same function 0x3988f00, so accepted input does not differ at this level.
- 29 of 30 helpers agree outside their fields in the same build. 0x398b460, the `Option<u64>` reader, has its u64 visitor
  inlined in #115 (674 bytes) and called here (240). It is registered from another build. No credit is taken for helpers.

## Inference and unknowns

- That `n` has one more wrapper than `d` is inferred from the cleanup code. The name `UnvalidatedString` is taken from the model, and the
  validation applied later is not visible here. That `n` is a name and `d` a description or amount is not established.
- The limit is a build device that reproduces the inlining, not a claim about the node's flags.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field, and shifts and extends the
extent.

## Reproduce

Python 3.12, pyelftools, rustc and cargo 1.95.0, from the repository root. `work/deps79` is the locked dependency build that
`../RE-005-i3912-buffered-dex-vote-match/build.sh` makes when it is absent.

```sh
p=research/work-items/RE-005-i3912-buffered-vault-modification
bash "$p/build.sh" work/va1 work/deps79; bash "$p/build.sh" work/va2 work/deps79
bash "$p/build.sh" work/va260d work/deps79 260 DecimalString
python3 -B "$p/check.py" --build work/va1 work/va2 | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/va260d | diff "$p/control.log" -
python3 tools/run_tests.py --only tests/test_action_wire_buffered_structs_115.py
```
