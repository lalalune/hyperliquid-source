# RE-010 registering a question and adding an outcome, exchange copies

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to 0x2c5d0f0..0x2c5d4ae (958 bytes) and 0x2c21ec0..0x2c22785 (2,245 bytes)?

Result: both match. No byte differs outside relocation fields.

## What the functions do

* 0x2c21ec0 adds an outcome to a question, pays the holders and publishes one update. It is the
  source of [0x5554e80 and 0x5554660](../RE-010-node115-exchange-question-outcome/README.md), with
  the step that appends the update inlined.
* 0x2c5d0f0 registers a question. It validates the 48-byte request, applies the prepared question,
  publishes one update with the new question and its id, and returns the id. An earlier packet
  [described it](../RE-010-i3919-exchange-question-create/README.md) with 74 differing bytes.

## What decides the bytes

* The append is an ordinary function that takes the array iterator with the one update:
  `events.extend(updates.map(Event::Update))`. It is in another codegen unit than its callers and
  is inlined only by the thin LTO step. Marked `#[inline]`, or written in the caller, it gives a
  block copy of the update. Then 0x2c5d0f0 has 770 or 773 bytes and 0x2c21ec0 has 2,179 or 2,195.
* 0x2c5d0f0 has a direct caller. If only its address is taken, the compiler returns the result
  pointer in one more instruction (961 bytes). Whether the caller uses the id makes no difference.
* The number of codegen units matters: with 8 the bodies have 2,238 and 944 bytes.
* The earlier hand-written guard with `reserve` and `forget` is not needed. The row is copied from
  high to low addresses because it goes through the event constructor.

## Build

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, jemalloc symbols. The macro
`own_unit` adds unrelated map code to four modules so that rustc puts them in units of their own.
That code gets no credit. A script takes the place of the linker and keeps the objects. Nothing is
linked or run.

## Operands

[records.json](records.json) lists every field with the destination read from #115 and what the
rebuild has there. [bodies.bin](bodies.bin) has empty fields. [placed.bin](placed.bin) has these
destinations in the fields and is the registered body.

* Equal bodies outside relocation fields: the vector growth, the drop of the array iterator, of the
  event vector, of the holders, of their iterator and of the question, and `panic_in_cleanup`.
* Tree walk 0x2445700 (`IntoIter::dying_next`): the rebuild has the same node offsets (parent at
  +0xb0, children at +0x198) but another block order, 958 bytes against 938.
* Stand-ins with the observed signature, identified in the two packets above: 0x3c09590, 0x3bf4430,
  0x3c093d0, 0x4524e40, 0x3c08a60, 0x3c07ba0.
* Stand-ins whose bodies differ: 0x2c219d0 (pays one holder), 0x241a3c0 (publishes the events) and
  0x24722c0 (drop of the set of outcome ids). The set is an opaque type here.
* The caller location is `l1/src/exchange/impl_outcome.rs:355:50` in #115. The rebuild names its own
  file, so its content is not compared.

## Limits

The unwind record (range, frame program, personality, call-site and action tables) of every
function is equal too, measured with `tools/unwind_compare_115.py`.

Type and function names are inferred. The payloads of errors, updates and events are placeholders
with the observed sizes and tags. No callee gets credit. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-question-events-inline/check.py            # saved bodies
python3 -B research/work-items/RE-010-i3919-question-events-inline/check.py --rebuild  # builds again
```

The check also changes every byte outside the fields in turn and requires that each change is found.
Raw output: [offline.log](offline.log).
