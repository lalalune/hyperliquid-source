# RE-005 #3912: MessagePack delayed broadcaster ownership and map adapter

- Component: action-wire; Linux x86-64 hl-node #115.
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `96db03a0658125bfe152d7bd652ada552e0118b3`.
- Inspected reference: `a9c19473ef9576689483f4613553c7abb11752a4` (origin/main).
- Static observations plus independent Rust semantic models. No captured execution,
  emulation, signing, network input, normalized byte comparison or gate claim.
- Ownership: only this new directory. Earlier packets and commits are unchanged.

## Question and overlap

The two earlier action-wire-ownership packets recovered JSON delayed-envelope
and broadcaster readers, leaving the MessagePack counterparts unresolved. This
packet binds the MessagePack envelope/vector chain and closes the normal-return
broadcaster map adapter and both name predicates, conditional on child results.
The existing delayed-action packet establishes writers; it is not reader evidence.
The final fetched main already has a compiled comparison for string predicate
`0x54725a0`, labelled NodeStreamRole in `RE-012-node115-artifact-and-stream-msg`,
and relocation work in `RE-012-i3927-node-runtime-relocations-wave2`. That shared
predicate is supporting context, not new reconstruction credit. The new finding
is its caller-backed ownership under the delayed broadcaster reader, the second
bytewise predicate, header gate and normal-return map adapter. Address searches
found no competing packet for `0x478fcd0`, `0x5472380` or `0x5472490`. The seed catalogue has no inferred-address seeds.
The mapped inventory's broadcaster expecting formatters provided discovery leads,
not function-boundary or successful-reader proof. No JSON dispatcher is changed.

## Binary observations

Coordinates are original ELF virtual addresses. `observations.json` records ELF
file offsets, full FDE hashes, compact original instruction bytes, all 66 direct
branch edges and 17 calls of the four core FDEs, and validated incoming E8 edges.
FDEs are decoded from `.eh_frame` and cross-checked with `.eh_frame_hdr`.

| Role | FDE, exclusive end |
|---|---|
| Broadcaster reader/header routing | `0x478fcd0..0x478ff4c` |
| One-entry map key/payload adapter | `0x5472380..0x547248f` |
| Bytewise key-name visitor | `0x5472490..0x547259a` |
| String key-name visitor | `0x54725a0..0x547260d` |
| Shared marker/key decoder, context | `0x4ad6880..0x4ad6f69` |
| Delayed envelope, context | `0x4acfff0..0x4ad2650` |
| Vector reader, context | `0x58c9740..0x58c99dd` |

The first four (including the already compared string predicate) total
**1,282 bytes of static evidence scope**, not reconstructed
byte coverage. Incoming calls validate the chain:
`0x4b47257 -> 0x58c9740`, `0x58c97fe -> 0x4acfff0`, and map/sequence
sites `0x4ad05e6` / `0x4ad1f6b -> 0x478fcd0`. The vector tests element tag
2 for error and copies records with stride `0x148`. The envelope's map path tests
its broadcaster seen byte at stack +0x40 against 2, rejects repetition, calls the
reader, checks its error tag 1, and obtains selector from child result +1.
Record assembly writes selector at temporary +0x465 relative to record +0x340:
native **+0x125**, agreeing with the established JSON/writer layout.

### Map count and cached marker

The reader checks parser +0x20 against 1 (no cached marker). Fresh input advances
pointer +0x10 and decreases remaining length +0x18; marker class and payload are
cached at +0x20/+0x21. Fixmap maps to class `0x80` plus its low nibble. Map16
(`0xde`) reads two big-endian count bytes; map32 (`0xdf`) reads four. Each tests
count **exactly one** before `0x478fda7 -> 0x5472380`, resetting the cache to 1.
Counts other than one produce outer error tag 1, inner tag 4 at +8 and the u32
count at +12 (`0x478feb3..0x478febd`). Thus `81`, `de0001` and `df00000001`
all reach the same map adapter: this gate does not demand a minimal header.

An empty fresh stream has its own EOF branch. Truncated wide counts consume the
available bytes and take the fallback path; they do **not** reach the map adapter.
Non-map markers also take the fallback through `0x4ad6880`, then unit-payload
helpers `0x4893420` / `0x4893490`. This packet does not implement their error
formatting or claim complete fallback acceptance. It is not a complete wire parser.

### Key, child and result ownership

Both name visitors accept exactly `Evm` and `Broadcaster`, with case-sensitive
lengths 3 and 11. The bytewise visitor contains all fourteen character compares;
the string visitor uses overlapping word comparisons. Successful result words
are `0x0009` and `0x0109`: status byte **9**, selector **0/1**. Unknown names
reach `0x47d2d80`; the relocation-backed expected-name table at `0x64aa040`
resolves to `0x9292a8` / length 3 and `0x9292ab` / length 11. The marker decoder
calls the visitors at `0x4ad6ca1`, `0x4ad6d2b` and `0x4ad6d56`.

The complete 271-byte map adapter has these normal-return paths:

| Child result | Action in adapter |
|---|---|
| Key status != 9 | Preserve all 32 error bytes at outer +8; outer status 1; no payload call |
| Selector 1 | Call `0x479cce0` with `Broadcaster`, length 11 at `0x936142` |
| Selector 0 | Call `0x47aaa80` with `EvmTxHash`, length 9 at `0x93ea98` |
| Broadcaster child status 9 | Copy 20 bytes from child +1 to outer +2; selector 1; outer status 0 |
| Broadcaster child status != 9 | Copy 32 error bytes from child +0 to outer +8; outer status 1 |
| Evm child status != 1 | Copy 32 bytes from child +1 to outer +2; selector 0; outer status 0 |
| Evm child status 1 | Copy 32 error bytes from child +8 to outer +8; outer status 1 |

The machine branch treats any non-1 selector as the Evm branch; interpreting
that selector as 0 assumes a successful valid key-reader result. Do not confuse
key success tag 9, outer success tag 0, variant 1, and outer error tag 1.
Unused result bytes have no guaranteed value. The adapter returns immediately
after one payload; it does not consume a second key or a closing token.

## Independent Rust and replay

From repository root, with Python/Capstone and pinned rustc available:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-rmp-broadcaster/replay.py
python3 -O -B research/work-items/RE-005-i3912-action-wire-ownership-rmp-broadcaster/replay.py
(cd research/work-items/RE-005-i3912-action-wire-ownership-rmp-broadcaster && sha256sum -c MANIFEST.sha256)
```

No-argument replay writes only a temporary model executable under ignored `work/`,
then removes it. `--write` explicitly regenerates observations. `model.rs` is
independently authored MIT Rust: exact key recognition, fresh map-header routing,
and the complete normal-return map adapter with opaque supplied child results.
It is not an allocation/error-formatting implementation or a native-ABI claim.
Two optimized builds produce identical executables (hash in validation.txt).
Python expectations use authenticated predicates, data and copy layouts. They
cover 3,587 names (all one-byte replacements, prefixes and suffixes), 65,817
headers (all 65,536 map16 counts plus width/count boundaries and truncations),
and 1,024 patterned child-result cases (all status bytes for each valid selector).
The harness uses `0xa5` to expose untouched bytes; that is not target padding.

Seven corruption controls bypass the whole-file digest gate: three count/branch
changes, selector change, key-byte change, payload-call displacement and variant
relocation. Seven half-open FDE controls reject interior starts/exclusive ends.
Original code is only statically parsed; no emulation or native execution occurs.
No machine bytes are transplanted into Rust. No masks or byte-equality credit.

## Verification and remaining gaps

`validation.txt` retains commands, tools, results and the initial failed endpoint
check. `make doctor verify` and `make -j2 reproduce` passed; verbose logs are in
`work/worker15/`. Full suite and catalogue integration belong to the coordinator.

Complete payload parsing (hex/binary/array forms), shared marker-dispatch error
semantics, error allocation/unwinding, indirect caller census, whole-envelope
map/sequence validation, integrated Rust ABI and whole-node identity remain open.
The four core CFGs include unwind edges where present, but helper closure is not
claimed. Next: close the two payload readers' fixed-width acceptance and error
contracts against their `Broadcaster` / `EvmTxHash` type-name branches.
