# RE-002 node 115: two-variant enum drops (niche byte test, two tail jumps)

Status: **3 windows, 45 bytes, relocation-qualified** (bytes equal outside the two rel32 fields). Dependency rust-core.

## Observed (offline.log)
- 0x15bfce0, 0x1733ee0, 0x2ac07b0: cmp byte [rdi+0x10],2; je rel32; jmp rel32 (15 B), each exactly one .eh_frame FDE.
- No vtable slot holds them; they are reached by direct calls.
- Both targets of each are registered drop-glue windows: 0x15c0060 / 0x15bb590 and 0x17341d0 / 0x1730510 are hyper
  client::dispatch Sender drops (128 B each); 0x2ac5880 / 0x2aa4980 are drops of an unidentified type (252 B each).
  A hyper PoolTx-style enum (HTTP/1 and HTTP/2 senders) fits the first two, but that is **inferred only**.

## Rebuilt
build.sh compiles pair.rs with rustc 1.95.0 (opt-level 3, one codegen unit, PIC, --emit=obj). An enum of a struct
with a bool at +0x10 and a second struct puts the second variant at niche value 2. Both payload drops are kept out
of line by giving them large Drop bodies and three extra users; the payloads are stand-ins, not the node types.

## Selection rules (pairs.py)
Exact FDE extent; equal bytes outside the two rel32; both jumps land on the start of registered windows whose labels
name drop glue. Component comes from the je target window.

## Reproduce
    bash research/work-items/RE-002-node115-core-enum-pair-drop/build.sh work/core-enum-pair-drop
    python3 research/work-items/RE-002-node115-core-enum-pair-drop/pairs.py build work/core-enum-pair-drop/pair.o
    python3 research/work-items/RE-002-node115-core-enum-pair-drop/pairs.py verify
