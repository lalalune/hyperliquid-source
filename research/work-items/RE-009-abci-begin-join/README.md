# RE-009 #3923 · Begin-block join on mutable entries

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 591b08e54dd87fe459f0c33d267f03e37391d7d3 with the
[begin-visit](../RE-009-abci-begin-visit/README.md) trace.
Which context reaches the visitor in the join's serial arm?
One rayon-core dependency allocated to abci through the begin-block
call at 0x54b87ff. No gate change.

## Evidence

ELF VAs. [census.json](census.json) records the complete FDE
[0x59e5780, 0x59e5c25), call-site bytes and two distinct paths
from 0x54b66b0. The grouped driver at 0x5b35340 calls worker
0x59eeab0. Both of its hot tail jumps enter this join. At +0xfa
the join loads 0x5660240 as the queued job's execute address.
At +0x19b it loads the word at context offset 80 and at +0x1cc
spills it to the stack on the serial path. A zero count skips
the loop. Otherwise the visitor at 0x5942dc0 receives that stack
address and the current entry. The loop advances by 288. On split
the join checks the midpoint and can call 0x59eeab0 again.
The inline job 0x5445e40 calls the 0x5b34c40 bridge.

[join.rs](join.rs) expresses this with a Rayon consumer whose folder
holds a borrowed context. The serial loop passes the address of a
local copy of that reference. The callback is external. Mutability,
the meaning of the word, the concrete consumer and the application
types remain unknown. The simpler scratch model from begin-visit
produces a 1192-byte join. A 296-byte stride still produces 1189
bytes but fails the comparison.

## Implementation and comparison

Two builds reproduce the complete [object body](bodies.bin) and
records. 1090/1189 bytes agree raw and 1069/1069 outside 30 four-byte
relocations. PC32, PLT32 and GOTPCREL operands have addend -4.
Both TPOFF32 operands are checked against FS offsets -1120 and -1112.
CFI and LSDA agree after mapping rust_eh_personality to 0x5cad7b0.
Only the 112 bytes in non-TLS operands survive a one-bit change
under comparison. Replaying decoded destinations rejects all 1189
mutations. This tests placement consistency only.

The equal-length FDE census finds one peer, 0x59e65e0. Its execute
address 0x566c4d0, visitor 0x5943f40, worker 0x59eef80 and inline
job 0x5446370 differ. All four substitutions survive comparison and
fail placement. The peer receives no credit.

Both panic strings and three Rayon Locations agree by content or by
crate-relative file and coordinates. Two crossbeam-deque Locations
differ at +0x416 (87:30 versus 64:33) and +0x434 (427:29 versus
407:29). Deque pop, inline job and StackJob drop qualify separately.
Resize, steal, worker, execute and visitor differ in this build.
GOT targets are decoded but their implementation identity, the panic
payload vtable, TLS layout and whole ELF remain open. Next compare
the execute path via 0x5660240 against the alternate 0x566c4d0.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12
and repository analysis dependencies. The [verifier](verify.py)
uses the [row-lists](../RE-009-abci-row-lists/README.md) locked
offline dependencies, including Rayon 1.10.0 and rayon-core 1.12.1.
It builds join.rs as run.rs with rustc 1.95.0, LLVM 22.1.2, edition
2024, opt-level 3, overflow checks, PIE, eight CGUs, staticlib,
ThinLTO and saved objects. No probe or captured program runs.
See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-join
rustfmt +1.95.0 --edition 2024 --check "$d/join.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/join26bfresh.log
cmp "$d/offline.log" work/join26bfresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x59e5780 --stop-address=0x59e5c25 artifacts/node/115/hl-node
```

On a base without this window run `bash "$d/register.sh"` and
`make catalogue` to register the selected join.
