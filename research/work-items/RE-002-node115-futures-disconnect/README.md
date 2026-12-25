# RE-002 #11389. Bounded channel disconnect future

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates. The earlier [209-byte Map candidate](../RE-002-i3929-harness-same-extent-census/)
has ten differences outside its compiler fields. Are these caused by
different control flow or by the order of independent stores?

## Observations

| .text FDE | Compiler role | Original | New raw | Fields | Placed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x15d0080 | Map::poll | 146/209 | 156/209 | 14 | 209/209 |
| 0x15d2020 | StreamExt::poll_next_unpin | 470/534 | 470/534 | 16 | 534/534 |
| 0x15e80d0 | Receiver::drop | 605/709 | 605/709 | 26 | 709/709 |

The [unplaced compiler pool](bodies.bin) matches 1,231 of 1,452
bytes. All 1,228 bytes outside the 56 four-byte fields agree. Three
zero bytes within fields agree by chance. [After placement](placed.bin)
all 1,452 bytes agree without masks. Both pools follow the table order.
[Records](records.json) preserve every field, before and after comparison,
alternate scheduler outcome, previous compiler hash and mutation check.

The node contains the Map panic message, source coordinates in
futures-util map.rs (62,17) and into_future.rs (84,42 and 87,41), and
the bounded channel's mpsc/mod.rs (985,29, 1087,37 and 1115,70).
The latter agree with the [0.3.31 channel evidence](../RE-002-node115-dep-vendored-crates-futures-channel-proof/).
The [Hyper client probe](../RE-002-i3929-p01-hyper-fork-client/)
uses a bounded Receiver of an empty enum for disconnect notification.
In the prepared probe the SHA-256 of src/proto/h2/client.rs is
`111a423d036ed244b45affd0631bf7e624ee0b2b563e1ef5e914938de16052f7`.
Lines 126–133 convert that receiver into a future and map its
completion to unit. This explains the [independent Rust probe](lib.rs).
Other uses with the same layout remain possible. The exact original
application types and upstream revisions are unknown.

## Compiler experiment and blocked MIR round trip

[Rebuild](rebuild.py) uses the small locked futures-channel and futures-util
0.3.31 dependency graph. rustc 1.95.0 builds an rlib, then [a separate
binary](main.rs) with ThinLTO. Both use 16 codegen units, checked
overflow, optimization level 3, and saved compiler output. The executable
is never run. The direct compiler output reproduces the earlier Map and
both [Wave 17 helper](../RE-002-node115-concrete-crates-wave17-census/)
hashes. The helper sections remain unchanged.

At +51, rustc writes the completed state before spilling the receiver
pointer. The captured Map writes the pointer first. These two instructions
occupy 11 bytes and share the first byte. A single LLVM 23.1.5
`-misched=ilpmax` pass puts the stores in the captured order but reverses
two pairs of panic-argument LEAs. This leaves differences at +107, +114,
+132 and +139. [Controls](controls.bin) holds the two unplaced 209-byte
objects in that order.

Apply the following options to the complete saved post-ThinLTO Map module.
All llc calls use `-O3 -filetype=obj -trap-unreachable -no-trap-after-noreturn -x86-relax-relocations=false -relocation-model=pic -function-sections -data-sections`.

1. Stop after the default machine scheduler with
   `-misched=default -save-temp-labels -simplify-mir -stop-after=machine-scheduler`.
   Preserving the temporary labels gives distinct EH labels.
2. LLVM 23.1.5 emits one invalid memory annotation on an eight-bit load.
   The machine IR contains a transient pointer in place of the numeric
   !range metadata ID. An unchanged `-start-before=machine-scheduler`
   replay fails with `expected metadata id after '!'`. The checker
   requires this failure, identifies exactly one malformed annotation
   and omits that annotation alone. No instructions, registers, block
   order, symbol references or compiler data are edited. A default
   reschedule reproduces every original Map byte and relocation.
3. Resume with `-start-before=machine-scheduler -misched=ilpmax`.
   The resulting complete section retains the same 14 compiler
   operands. All ten previous literal differences disappear.

This is a reproducible scheduling experiment. The original node build
flags and original exception tables remain unknown.

## Link calculation

Zero all three subject FDEs before prediction. The resolver rejects
attempts to read those bodies. The target image is one prior source of
role and address hypotheses. No target operand of the three functions
is read to calculate placement.

* Complete disjoint siblings at 0x16d7000, 0x2970140 and 0x2a0f5f0
  match the ordinary compiler sections outside fields. Their fields
  supply common GOT and PLT references. Check the sched_yield and
  syscall slots against dynamic imports. The separate 0x15bde40
  cleanup calls Receiver::drop and supplies the matching bounded
  channel Arc slot through two independent references.
* The compiler Map's first two relocations name exactly the two
  separately compiled helpers. Bind them to the earlier Wave 17 starts.
  Require each helper's entire predicted FDE to match independently.
* The 0x15e7b80 cleanup supplies repeated queue pop, mutex and poison
  cleanup calls. Its message, poison vtable, and two Location objects
  are independent local witnesses. The queue pop supplies its own
  diagnostic and Location. The vtable relocation agrees with the
  poison cleanup address. The atomic waker Location is unique.
* Duplicate diagnostic data require an inference. Group file/path and
  line/column matches by occurrence order within their ELF sections.
  The Map group has three copies and the mpsc group five. Check
  that independent peer references form complete groups. The Map
  diagnostics at 0x15cf430 select one group. The local queue, poison
  and drain locations select the other. The remaining StreamFuture
  message and locations and the parked-task location also agree with
  nearest-address selection relative to their local anchors. This
  grouping is verified on this image only. Both candidate sets are
  recorded to make the assumption reviewable.
* Write S + A - P for each field. Verify the raw and placed sections
  only after all values have been computed. One-bit mutations at
  every literal byte, missing operands and every single eight-byte
  shift of a target address fail the checks.

No other functions, helper implementations, data objects, unwind
sections or whole-crate gates are credited.

## Offline replay

Use Linux x86-64, cached [locked crates](Cargo.lock), Rust 1.95.0,
LLVM 23.1.5 llc, Python 3.14 and pyelftools 0.33. Run from the root

```sh
set -eu
here=research/work-items/RE-002-node115-futures-disconnect
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py"
```

[Offline log](offline.log) records two fresh builds and a third in a
separate checkout path. No captured code or link probe was executed.
