# RE-005 #3912 · Read-only objects of the action-wire functions, lower half

Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.

Question: action-wire functions named 834 data addresses outside every registered data window on 2026-12-25. Which
compiled object fills each of the 417 addresses below 0x7dbb96 (all in `.rodata`)? The upper half is a separate packet.

## Method

1. [wanted.json](wanted.json) lists the 417 addresses and every registered function that names one of them.
2. [steps.tsv](steps.tsv) has the builds: the build scripts or harnesses of the packets that registered those functions.
   [step.sh](step.sh) runs one. The tools in [cross/](cross/) let them run on a Mac without a Linux linker or C compiler: they add
   the Linux target, skip the C parts of dependencies and keep the objects that rustc hands to the linker.
3. [place.py](place.py) pairs a compiled function with a #115 function of the same size whose bytes are equal outside the
   compiled relocation fields. For each PC32 relocation, the #115 operand minus the compiled addend is the address of the
   compiled data symbol. The complete piece around the symbol is compared there: a whole input section, a NUL-terminated
   entry of `.rodata.str1.1`, or one entry of a merge-constant section. The build that agrees on the most objects is kept.
4. Jump tables are PC32 cells in the object. They are linked as label offset in the compiled function + function address -
   table address. [verify.py](verify.py) also requires each label to be an instruction start.
   The object of the step `error-display` came from the agent working on the upper half, whose script runs the commands of
   [display.sh](display.sh) with the target flag written out; it was not built a second time with this packet's tools.
5. [seal.py](seal.py) writes [objects.json](objects.json) (extents, relocations, labels, digests of the compiled functions
   with zeroed fields) and [compiled.bin](compiled.bin) (the bytes as rustc wrote them). `linked.bin` is the same with linked
   table cells and is the source of the [data shard](../../data-windows/action-wire-rodata-low.json).

## Result

The numbers are in [offline.log](offline.log), the output of `verify.py --check`. [open.tsv](open.tsv) lists each address of the lower
half that has no window yet, with the functions that name it.

## What comes from #115

The bytes and extents come from the compiler. The address of each object is read from the #115 instruction, as the owner
decision of 2026-12-17 allows for relocation fields, so the operands of these functions are not independent evidence for
the addresses. The content is: a wrong operand would have to land on an equal object. Table cells use the #115 addresses of
the function and the table.

## Limits

- A window belongs to `action-wire` when an action-wire function compiled here names the object. `referencing_components` in
  objects.json lists all components whose registered functions name it; many constants and strings are shared.
- `differ` in objects.json counts the other data references of a paired function whose compiled object is not the #115 one
  (for example another type name). Such a function shows the objects it agrees on and nothing more.
- Where part of an object was registered before, only the rest is registered here (`windows`).
- No code window, component gate or owner changes. The order of the objects in the original link is not reproduced.

## Reproduce

```sh
p=research/work-items/RE-005-node115-action-wire-rodata-low
python3 -B $p/verify.py --check
python3 -B tools/run_tests.py --only tests/test_action_wire_rodata_low_115.py
# builds: rustc 1.95.0 with the x86_64-unknown-linux-gnu target, crates cached, GNU coreutils
export CARGO_TARGET_DIR=$PWD/work/aw-low HITS=$PWD/work/aw-low-hits.json
cut -f1 $p/steps.tsv | while read -r s; do bash $p/step.sh "$s" < /dev/null; done
python3 -B $p/seal.py $HITS   # rewrites objects.json and compiled.bin
```
