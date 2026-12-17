# RE-015 #3909 Global configuration • unit type diagnostics

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base d4011f578df4eb9ec4d63688c945d5df203ef133.

## Reproduce

From repository root with rustc 1.95.0, Capstone 5.0.7 and Python 3.12.3

```sh
q=research/work-items/RE-015-chain-codec-115/json-payload-type
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

offline.log contains tool versions, input and two-build checksums, locked
offline tests, full selected FDE bytes and disassembly in ELF VA coordinates,
RELATIVE slots with file offsets, literal and table bytes, fixture digest
and raw comparison counts. Only reconstructed programs run. Run the sibling
json-payload-syntax, json-quoted-value and json-unit-object check.sh scripts
sequentially for the earlier contracts. Replay imports the syntax oracle.

## Evidence

Calls at 0x1e3e8c7 and 0x3fd2857 pass expected-type tables whose +24
slots 0x6424418 and 0x647f588 lead to 0x26a1760 and 0x38dbd40.
Both write four bytes at 0x459e48 (unit). The shared 0x64e0900
slot resolves to [0x5c54bd0,0x5c54c2e), which pairs the unexpected value
with this expected formatter through 0x5c57950 and the template at
0x44f07a. At 0x5c55110 tags other than 3 and 7 reach 0x5c4f380.
The table at 0x945134 dispatches tags 0, 5, 10 and 11 to boolean,
string, sequence and map. The 0x64e08f8 string decoder is 0x5c56b60
as in json-byte-escapes and json-unicode-escapes. Error discriminant 2
bypasses formatting. Successful strings commit the closing quote and
booleans commit their last letter. Neither container opener is consumed.

The template ends in unit. Under the sibling json-initial-location
contract this rules out an embedded terminal decimal location at
0x5c53f00 via 0x5c54e68. The message starts with code and line zero.
The wrappers at 0x2cf8390 and 0x4671240 correct it using the current
raw cursor. Repeating correction preserves the nonzero line.

## Implementation and comparison

Independent MIT Rust in src/node115-chain-name-codec previously declined
all four types. read_chain_value_detailed now returns InvalidType with
a positioned message. The existing entry points retain their narrower
result and propagate malformed string syntax. The decoder shares the
key escape logic and uses Rust Debug for string rendering.

The static comparison extracts templates, branch tags, ASCII fast path
and literals. It applies the earlier reader contracts to two sites,
five key encodings, two offsets and four suffixes. Both booleans, both
containers and 190 strings (93 direct printable bytes and their Unicode
escapes plus four lengths/content cases) yield 15,520 matching tuples
including exact messages. Five mutations of cursor, code, line, column
and message rejected. 18 Rust tests passed including escaped newline
and malformed escape cases.

No target execution, compiled identity comparison, normalization, new
window or gate claim. Slow Debug escapes and Unicode printability are
assumed from rustc, outside this differential set. Upstream UTF-8,
numeric payloads, allocation, unwind and general formatter closure
remain open. Next trace the signed and unsigned entries to 0x1d76380
and its second-site counterpart before modeling numeric errors.
