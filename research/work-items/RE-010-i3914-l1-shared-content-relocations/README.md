# RE-010 #3914 · l1-shared relocation fields placed by compiled content

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only.
Question: how many relocated fields of registered l1-shared windows follow from what our compiler
emitted for the referenced object, without reading the field in the target?

## Result

| | |
| --- | ---: |
| Windows (bytes) | 43 (240,727) |
| Fields placed, all equal to the target | 885 |
| Fields left masked | 3,053 |
| Raw-equal bytes | 226,019 -> 229,551 (+3,532) |
| Windows that become fully raw-equal | **0** |

No new window, no gate change. l1-shared relocation closure stays open.

## Method

Nine harness packets were rebuilt unchanged; six of them hold these 43 windows. For each field the object
file names the referenced symbol. [verify.py](verify.py) stores what was compiled for it in
[content.json](content.json) and looks that up in the target. A field is placed only if exactly one
place fits.

| Rule | Fields | Destination |
| --- | ---: | --- |
| allocator | 293 | the one GOT slot of the registered jemalloc function of that name |
| body | 269 | the one GOT slot whose function has the compiled length and bytes outside its own fields |
| constant | 239 | the one aligned place in `.rodata` with the compiled bytes |
| stub | 84 | the PLT stub of the imported name |

Every recorded field of every l1-shared window (15,381) is `0xCC` in the image the search uses. The
real bytes are read only in the comparison, after all destinations are fixed. The compiled body
registered earlier selects the function in the build, not the target.

Two exclusions come from the harnesses, not from the score:

- A callee whose symbol names a harness crate is never placed. Its types stand in for node types. A
  trial without this exclusion placed 17 direct calls wrongly in two packets.
- A function with several copies is placed only through a GOT slot, and only if one copy has a slot.

## Limits

- A body match shows equal code outside relocated fields, not the function's name. Two of the matched
  bodies are short panic calls with 12 and 16 compared bytes.
- The tested bodies are ones we already registered; the placement adds operands, not semantics.
- What blocks the rest: calls to stand-in instances, panic Locations and short strings that occur
  more than once, and constants the harness does not reproduce. The other harness packets tried,
  RE-008-node115-consensus-identity-batch-31 (74 windows),
  RE-008-node115-vote-tracker-rmp-serialize (12) and RE-002-node115-elf-rmp-message-readers (12), gave no field under these rules.

## Reproduce

```sh
p=research/work-items/RE-010-i3914-l1-shared-content-relocations
python3 -B $p/verify.py
python3 -B -m unittest tests.test_l1_shared_i3914_content_relocations_115
```

To read the content again, build a harness with
`RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked`
into its own target directory and pass `--extract PACKET=DIR`. The three `RE-002-node115-elf-*`
harnesses stop at the link step, after their objects are written. [offline.log](offline.log) has both runs.
