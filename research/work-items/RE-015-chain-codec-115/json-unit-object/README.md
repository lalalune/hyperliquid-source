# RE-015 #3909 • JSON chain objects and unit payloads

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4bb7ee18a16b40bd93c8d0d9cab4c1978f668a7a.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0,
Python 3.12.3 and Capstone 5.0.7 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-unit-object
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The script specifies locked offline Cargo checks and optimized rustc
builds. offline.log records source, lock and repeat build hashes, linked
ELF VAs, complete FDE disassembly for six functions, table bytes,
unvisited instructions, vector hash and outcomes. No captured code runs.

## Evidence

The outer readers at 0x2674e40 and 0x467f590 test byte +72. When
clear they check and decrement +73 before consuming the left brace.
Zero on entry takes the trap path. One selects code 24 via the peek
helper. Normal object paths restore a decremented budget after key or
unit handling. Calls at 0x2674f1a and 0x467f66a reach the chain-key
readers 0x1ded990 and 0x3f7be60. Signed tables at 0x5f2984 and
0x7d3fb0 forward tag 4 to error handling and map each other tag to
a call into [0x1e3e7c0,0x1e3e8ea) or [0x3fd2750,0x3fd287a).

After leading whitespace the unit readers match 6e 75 6c 6c.
Each continuation commits the index before comparison. Mismatch
selects 9 and truncation selects 5. Successful returns clear eax.
At 0x2675041 and 0x467f791 the enclosing readers require 7d.
A wrong delimiter selects 10 and EOF selects 3. Both use current
position via 0x1d77b20 or 0x3ef3450 without advancing over a bad byte.

## Implementation and comparison

Previously read_chain_value declined every object. Independent MIT Rust
in src/node115-chain-name-codec now consumes one unit variant including
its closing brace. The convenience entry assumes unrestricted depth.
read_chain_value_with_depth projects the result and cursor for an
explicit budget. Reader depth mutation and native traps are excluded.

The replay imports the sibling json-quoted-value ELF and table readers.
It follows decoded scalar unit instructions, stopping at error helpers
or successful return. Stack saves and restores are ignored. The outer
model reads dispatch targets, successful tags, constants and calls.
It uses the sibling key and position contracts and interprets the
visitors. Two offsets, all four names, an unknown key, whitespace,
short reads and all byte substitutions at each continuation and the
closing delimiter gave 33,104/33,104 matching tuples. 15 Rust tests
passed. The initial depth mutation 1 to 0 hit the probe's out-of-model
unwrap. Changing it to 1 versus 2 tests the supported boundary.
All six mutations now fail the expected equality assertion.

No ABI, allocator, unwind, normalized or compiled byte comparison,
window registration or gate change. Invalid UTF-8 spellings and
payloads starting with other tokens remain outside the model.
Next trace the wrong-type branch at 0x1e3e8b8 and 0x3fd2848
through its error constructor and position correction.
