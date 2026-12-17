# RE-010 adding an outcome to a question

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDEs 0x5554660..0x5554e7e and
0x5554e80..0x555569e? The risk packets describe
[the question update](../RE-007-node115-risk-question-add/), 0x3c093d0, which
this function calls.

Result: one generic function compiles to both, 2,078 of 2,078 bytes in extent
and 1,966 of 1,966 outside operands in each.

## Observations

* The copies differ only in two callees: 0x5554170 and 0x5553c80 pay a holder,
  0x593be40 and 0x593cad0 publish the result.
* 0x3c09590 checks the request first. Its error is returned unchanged.
* 0x3bf4430 then returns the holders. If it fails, the result is error 0x193
  with code 8, whatever code the callee gave.
* 0x3c093d0 adds the outcome and returns the new question. Each holder is then
  paid in order. Status 0x25 continues, any other stops the loop.
* If either step fails, the byte at +0x2a8 is set, level 4 is reported at
  `impl_outcome.rs` 355:50 and error 0x155 is returned. Holders already paid
  are not restored here.
* On success one update with the question and its id is published.
* The holders are a `BTreeMap` or a `VecDeque` with 40-byte rows: a 20-byte
  address and two words.

## Inferences

* The check returns the holders together with both ids. Without the ids, 16
  more bytes of the error pass through the stack.
* The result of the second step is declared before the check runs. This decides
  which temporaries share a stack slot.
* The deque is wrapped in its own type. Iterating it directly swaps two
  registers, 8 bytes in all.
* The set of outcome ids is a stand-in type with an opaque drop. The target
  calls 0x5242f10, a walk over a B-tree. With `BTreeSet<u64>` in the probe, the
  compiler keeps parts of the question in registers and the body is shorter.
  The cause was not established.
* All names are inferred. The payloads of `Error`, `Update`, `Event`, `Payout`
  and `Status` are placeholders with the observed sizes, tags and niches.

## Build conditions

The probe is a program built with thin LTO and jemalloc, like the
[token action](../RE-010-node115-exchange-token-action/). `true` stands in for
the linker, and nothing is run.

The match depends on how rustc splits the crate. The drop functions of the
question, the ids and the iterator must be unknown to LLVM when it optimizes
this function. The macro `own_unit` adds unrelated map code to four modules to
get such a split. That code is not a reconstruction and gets no credit. With a
single codegen unit each body is 1,998 bytes, which is kept as a control.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and corruption
controls of the [three bodies](../RE-010-node115-exchange-three-bodies/) packet.
Every single-byte change of either target body is rejected.
[bindings.json](bindings.json) lists the 28 operands of each copy. The contents
of the caller location are not compared, since it names the probe's own file.

Functions marked `Contract` in [main.rs](probe/src/main.rs) are stand-ins. No
callee gets credit.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0. The dependencies are the vendored crates under `src/`, so
no registry access is needed. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-question-outcome/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-question-outcome && sha256sum -c MANIFEST.sha256)
```
