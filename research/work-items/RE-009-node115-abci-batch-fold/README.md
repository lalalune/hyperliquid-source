# RE-009 #3923 · the fold over the batches of the batch runner

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does the runner 0x22ed710 do with one batch? Its own body, in
[RE-009-node115-abci-batch-runner-parallel](../RE-009-node115-abci-batch-runner-parallel/README.md), only
calls 0x2706500 for this, and that call target was open.

## Result

0x2706500, a complete FDE of 839 bytes, is relocation-qualified: 787 of 787 non-relocation bytes are equal
and all 13 relocation fields are bound to a #115 destination. It is a new window. The symbol is
`vec::IntoIter::try_fold`, but the body is the inlined closure of the runner, so the window is first-party.
No gate changes.

```rust
let user = batch.user;
let nonce = batch.nonce;
let mut ok = gate(..);                       // 0x3c3cfc0
if ok {
    match admit(exchange, user, user, nonce) {  // 0x2c766e0, the address is both signer and user
        Ok(()) => {}
        Err(e) => { ok = false; drop(e) }       // a refused batch still runs, with every action refused
    }
}
let done = by_priority(rows).into_iter().map(..).collect();  // 0x22ee150, then 0x231b9c0
restore(done)                                // stable sort by action index, then drop the index (0x231b820)
```

## What the bytes show about the source

- The status type owns a reference-counted value, or something else that LLVM cannot see through when it
  drops it. Without one, the error of `admit` is dropped in place. #115 moves it first.
- The status type and the reply type are in different crates or modules. The drop glue of the reply is in the
  unit of this body and the drop glue of the status is not.
- The sort by action index comes from a helper in the crate of the reply type. 0x4f3cdd0 is called through the
  GOT, by this body and by 0x58679a0 in `apply_block`. So it is one shared instance of `driftsort_main`, while
  each caller has its own short insertion sort.
- The list that `by_priority` returns is consumed in the same expression.
- The address is borrowed again after `admit`. **What borrows it is not known.** `borrow` in
  [run.rs](probe/run.rs) stands for it and leaves no code.

## Method

[record.py](record.py) compiles three crates ([base](probe/base.rs), [up](probe/up.rs), [run](probe/run.rs))
with rustc 1.95.0, opt-level 3, overflow checks, thin LTO, PIE, rayon 1.10.0 and 5 code generation units for
the last crate. One padding module of no meaning moves the unit borders. The layout was found by search. It
is a property of the probe, not a claim about the units of #115. Other layouts of the same source match too.

The five controls each undo one point of the list above or of the code, and none matches: status without a
shared owner (733 bytes), address not borrowed later (880), partition kept in a variable (840), sort made in
the runner crate (864), refused batch keeps its flag (834).

The body 0x2775050 (99 bytes, drop of the result list) also matches this probe. It has a window
in the packet named above and gets no second credit.

## Not claimed

- `admit`, `by_priority`, `execute`, `text` and every `ext_*` are stand-ins. Only the calls to them are compared.
- 0x2705280, the fold over the actions inside 0x231b9c0 (1,632 bytes), **does not match**. The probe gives 1,610
  bytes. Its source in `run.rs` is the closest form so far. Two facts read from #115 are in it: `execute`
  (0x22ec9b0) returns the error of the check at once, and its result is a `Result` whose error tag 0xf is the
  niche of the reply tag, since the converter 0x36aec00 has no case for 0xf.
- 0x58679a0 and 0x5868030 (881 bytes), the same fold in `apply_block`, are not compared here.

## Reproduce

```sh
python3 research/work-items/RE-009-node115-abci-batch-fold/record.py --out /tmp/batch-fold
python3 -m unittest tests.test_abci_batch_fold_115
```

The first command builds the pinned crates offline, rebuilds both result files and compares them with the
committed ones. No #115 code is executed.
