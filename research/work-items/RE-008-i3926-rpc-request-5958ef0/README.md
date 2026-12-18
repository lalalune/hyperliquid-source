# RE-008 #3926 · Boxed RPC request cancellation at 0x5958ef0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
This packet tests the request left unmatched by the
[collector comparison](../RE-008-i3926-rpc-collect-5ad7af0/).
Only the complete .text FDE [0x5958ef0,0x59593a6) enters the consensus
registry. The analysis is static. No captured program or probe ran.

## Observations

The replay follows the call at 0x5a7a2c4 in 0x5a79730, whose source
locations include node/src/consensus/rpc.rs and node/src/consensus/server.rs.
Both cleanup paths in each row target the same next function.

| Caller | Call instructions | Destination |
| --- | --- | --- |
| 0x5ad7af0 | 0x5ad7b90, 0x5ad7c21 | 0x59d0e90 |
| 0x59d0e90 | 0x59d0ebc, 0x59d0f0c | 0x594bfe0 |
| 0x594bfe0 | 0x594c020, 0x594c048 | 0x5958ef0 |

The request checks +0xd80 and +0xd54 for 3. Byte +0x1b8 selects
3, 4 or 5 as in [0x5b279e0](../RE-008-i3926-rpc-call-5b279e0/).
The three pairs of call sites are 0x5959034/0x595907d,
0x59591cc/0x59591f2 and 0x5959059/0x5959104 respectively.
Here 0x5959276 adds 0xd8 and 0x5959285 jumps to 0x5954270.
The unwind path calls that same helper at 0x5959393. The other request
inlines part of client destruction on the normal path.

## Interpretation and limits

The same independently authored [Rust probe](../RE-008-i3926-rpc-call-5b279e0/request.rs)
reproduces this second request layout with Client destruction kept out
of line. Only the extra monomorphization root in main changes from
Option of Stream to a String and Client tuple. The table follows actual
linked calls in the probe to seven supporting bodies. They earn no
additional coverage here. The helper assignments use net-utils and
Tokio types from the locked offline build.

| VA | Inferred role | Bytes | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x5958ef0 | Request | 1206 | 1088 | 1066 |
| 0x5959dd0 | Connect | 269 | 221 | 213 |
| 0x59587d0 | Write | 262 | 227 | 218 |
| 0x5958200 | Read | 365 | 319 | 309 |
| 0x5954270 | Client | 253 | 200 | 181 |
| 0x59564d0 | Optional timer | 136 | 117 | 112 |
| 0x5952040 | Sleep | 96 | 80 | 72 |
| 0x5953bf0 | Handle | 43 | 37 | 35 |

All 1066 request bytes outside 35 four-byte object relocation fields
match. The [raw log](offline.log) records the edges and unwind checks.
The checker resolves each direct helper by linked destination and symbol
and checks the target slots, including close. It checks both one-byte
extent mutations and flips one bit per position with separate validation
of masked operands. No instruction or padding normalization is used.

The matching request is local to codegen unit 1. The compiled Box in
unit 0 points at a separate 1224-byte promoted request at both operand
offsets 65 and 105. The target call chain is established separately
from the compiled request and helpers. A joint Box-to-request build
remains open. Four units produce a 1200-byte candidate. Enlarging
the 80-byte saved area to 88 preserves the length and relocation
offsets but changes bytes 7 and 19 outside the fields.

The probe uses opaque storage, placeholder inputs and non-polling
wrappers. Poll semantics, argument values, concrete application types,
transitive callees, allocator imports, data, vtables, original compiler
settings and whole-ELF placement remain unresolved. No gate changed.

## Replay

Use fresh output directories on Linux x86-64 with Rust 1.95.0, the
locked net-utils dependencies, Python 3.12, pyelftools and Capstone.
[build.sh](build.sh) gives the exact compiler options including
two codegen units, the Client noinline attribute and threshold 225.
The static link permits unresolved imports. The initial capture used
the same checker with --record.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-request-5958ef0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-request-5958ef0-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
    sha256sum "$d"/probe/main.main.*.1.rcgu.o "$d/result.log"
done
objdump -d -Mintel --start-address=0x5958ef0 --stop-address=0x59593a6 artifacts/node/115/hl-node
```

Two clean builds gave object
d713197ab07c24285b0d1ac00eef6da5182029b0312b0f6974a3f13ab597c16b
and replay log
84f7eb69cb97191f9f9cebc71249fa7faaa093d1f5ca229a783d250106aa4967.
