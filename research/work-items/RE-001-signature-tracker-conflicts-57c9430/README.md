# RE-001 #3914 · Digests that conflict with a new vote: 0x57c9430 and 0x57c96c0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Question: what do the two lookups called by
[the signature tracker's add](../RE-001-signature-tracker-add-5afa7f0/) return?

## Result

| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x57c9430,0x57c96bb) | 651 | 635 | 20 | 631/631 | matched |
| [0x57c96c0,0x57c994b) | 651 | 635 | 20 | 631/631 | matched |

[harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO.
It is adapted from RE-001-i3917-bridge-signature-accept/probe; only `votes`, `keys`
and `hash_tracker` are new, and only the two lookups are credited here.
[check.py](check.py) compares complete FDEs and requires each of the five
relocated fields to reach the expected function. On a build it also compares the
callees: the tree search 0x4d380a0 and the ring searches 0x57f7210 and 0x57f93d0
are equal outside their own fields. Changing one unmasked byte must fail.
[offline.log](offline.log) has two builds with identical bodies.

**Not equal:** the collector the last call reaches, 0x5ba1640 / 0x5b71f70. This
build has 1,228 bytes for it, the target 840, because the build inlines the tree
iterator's step. Those bodies are registered from RE-009-abci-replay-digest-keys
and not from here. For that field only the name and address are checked.

**Build settings were searched for.** The match needs `codegen-units = 5` and
`-import-instr-limit=75`. They stand in for the unknown layout of the original
crates; the original settings are not recovered.

## Observations

* Arguments: result, tracker, a u64 height by value, a 32-byte digest by pointer.
* The map at tracker+0x18 is searched for the height. Its values are 72 bytes and
  begin with an inner map with 32-byte keys and 96-byte ring rows.
* The result is the absent value (0x8000000000000000 in the first word) if the
  height is missing, the inner map is empty, or it has one entry with this digest.
* Otherwise the inner map's keys are collected into a vector. This includes the
  digest itself if it is among several.
* The twins differ only in the collector they call.

RE-009-abci-replay-digest-keys reached the same reading from the call sites.

## Inferences

* Names are ours. The result lists the digests seen at a height where a vote
  conflicts, which its caller reports.
* The outer search stays out of line while the inner one is inlined. In the probe
  this needs one more function, in another module, between lookup and outer map.
  That suggests a raw tracker wrapped by a hash tracker, as the file name
  hash_signature_tracker.rs also does.
* The ring search must be in the same codegen unit as the lookup: only then does
  LLVM know that it does not write, and keep the length in a register across it.
* A filter chain with `?` and a `keys()` iterator gives the exact body. The same
  logic with `if` or `then` differs in block order or in the stack frame.

## Unknowns

Real type and method names, the 64-byte inner value, the other 40 bytes of the
outer value, and unwind data, which is not compared.

## Replay

From the repository root, with fresh directories. Static comparison only; no
built program or node is run. Needs Python 3.12 and pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-signature-tracker-conflicts-57c9430/check.py
python3 -B research/work-items/RE-001-signature-tracker-conflicts-57c9430/check.py --rebuild work/tracker-conflicts
```
