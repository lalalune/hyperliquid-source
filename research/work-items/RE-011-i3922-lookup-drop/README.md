# RE-011 #3922 · Single and batch lookup cancellation

Component evm-rpc. Reference 8fd44d014f. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Does the batch path suspend on the same lookup whose cancellation
handles the single-request path? Three new compiler-generated drop
windows. The poll implementations remain outside this claim.

## Reproduce

Use the repository root on Linux x86-64, Python 3.12, pyelftools
0.33, Capstone 5, GNU binutils 2.42 and rustc 1.95.0 (59807616e).
Only the locked fetch needs the network on a cold cache.

```sh
set -eu
p=research/work-items/RE-011-i3922-lookup-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-011-i3922-evm-rpc-server-macro/Cargo.toml
python3 -B "$p/rebuild.py" >work/lookup-drop.log
cmp "$p/offline.log" work/lookup-drop.log
for r in 2e065d0:2e066e3 2e060b0:2e06234 2df60f0:2df63b4 2dfcbc0:2dfcefe 2e3cb60:2e3ed03 2e38640:2e386ac; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

[Verifier](rebuild.py) gives the exact flags. It builds the existing
server-macro dependency graph offline for jsonrpsee-core and
jsonrpsee-types 0.26.2, http 1.4.2, serde_json and tikv-jemallocator.
It builds the [two opaque Arc payloads](../RE-011-i3922-router-captures/support.rs)
separately. The independent [Rust probe](lookup.rs) retains the three
drop pointers and the std::io::Error drop address, with ThinLTO, -O,
overflow checks, 16 units, cold callsite threshold 60, save-temps
and linker=true. Neither node nor probe is executed. Use --write to
regenerate and --register to replay the checked shard update.

## Evidence

- Change types: non-ui
- Proof of change: [Original object bytes](lookup.bin) and [hashes, symbols, raw differences, call edges, layout anchors, RELA, unwind and controls](records.json).
- Runtime logs: [Static replay](offline.log).
- Test results: Two fresh compiler runs agree. All three controls preserve size and relocation positions yet fail comparison. Truncation, opcode damage and omission of each field fail. Each individual eight-byte redirect passes masking and fails placement.

## Observations

ELF virtual addresses with exclusive ends. The [router service](../RE-011-i3922-router-captures/)
inner table points to poll 0x2e3cb60 and drop 0x2dfcbc0.
Drop at 0x2dfcd01 takes the subobject at +0x270 to 0x2df60f0.
Its two suspension arms call 0x2e065d0 at 0x2df6118 on +0x100 and
0x2e060b0 at 0x2df6133 on +0x118. The latter itself calls 0x2e065d0
at 0x2e060da on +0xa0. The poll side independently checks this nesting.

| Path | Offset from outer frame | State byte | Call to 0x2e38640 |
|---|---|---|---|
| Single | 0x270 + 0x100 = 0x370 | 0x464 | 0x2e3d46e |
| Batch | 0x270 + 0x118 = 0x388 | 0x541 | inlined batch control |
| Single within batch | 0x388 + 0xa0 = 0x428 | 0x51c | 0x2e3e745 |

Both single-request displacements plus 0xf4 coincide with the zero
stores at 0x2e3d43a and 0x2e3e70e. The callee reads +0xf4 at
0x2e3865a. The batch displacement plus 0x1b9 coincides with the
state read at 0x2e3d24d.

* Parent, 0x2df60f0..0x2df63b4. State 0 releases captures. State 3
  drops the batch and checks the leading word at +0x100 for the result
  niche 0x8000000000000000. The boxed residual at +0x108 is freed
  with size 40 after handling its message or I/O error payload.
  State 4 drops the single lookup. Both suspended paths clear +0xfa
  and clean a byte buffer at +0x60, headers at +0, Arc handles at
  +0x98 and +0xa0 and Methods at +0xa8. Other states return.
  The two Arc GOT slots 0x64e86c0 and 0x64e86c8 resolve separately
  to 0x5a8b480 and 0x5a8c0f0. The comparator requires both compiled
  Arc symbols to remain distinct through cleanup and unwind.
* Single, 0x2e065d0..0x2e066e3. Only state 3 enters cleanup.
  It releases the dynamic future at +0xc0 using its table at +0xc8,
  clears three bytes starting at +0xf0, drops the request at +0x50,
  clears +0xf3 and tests the leading dword against 3 for the residual
  result destructor. The exceptional path repeats those releases.
* Batch, 0x2e060b0..0x2e06234. State 0 frees the initial vector with
  a 16-byte element scale. State 3 drops the nested future, releases
  iterator storage (+0x80, capacity +0x90), cleans the response builder
  at +0x58, clears +0x1cb and walks the vector at +0x40 with stride 56.
  It clears the last two flags at +0x1cc. Other states return. The
  unwind path calls the separate builder and vector destructors.

| Window | Bytes | Raw equal | Outside RELA | Fields | LSDA sites | Masked matches / same size |
|---|---:|---:|---:|---:|---:|---:|
| Parent | 708 | 611 | 592 | 29 | 12 | 1 / 29 |
| Single | 275 | 243 | 243 | 8 | 5 | 1 / 121 |
| Batch | 388 | 334 | 332 | 14 | 5 | 1 / 93 |
| Total | 1371 | 1188 | 1167 | 51 | 22 | |

Whole compiler functions and ELF FDEs agree, including CFA and decoded
LSDA sites and filters. Four-byte PLT32 and GOTPCREL fields alone are
masked. Writing reference minus four minus field VA recovers all bytes.
GOT slots 0x64df4a0 and 0x64df4c0 resolve to 0x635de30 and 0x1680cab.
The control adds a word to the boxed parse error, removes the method
borrow after await and grows each batch item by one word. Two parent,
nine single and eleven batch positions differ outside relocation fields.
The parent changes at offsets 232 and 359, the size operands on the
two deallocation paths.

## Inference and limits

Request, BatchResponseBuilder, HeaderMap and Methods are real library types. Retaining
two borrowed spans across the await and conditionally transferring
request fields reproduces the single destructor. The callback, branch
conditions, borrowed values, extra non-dropping locals and item payload
are lifetime and layout models. Their original application types and
business logic are unresolved. The single constructor does not establish
the callback vtable or the contents of a response.

The boxed parse error models the observed owned message and I/O
variants. The probe does not determine the original parser type or
remote address representation. Retaining the std::io::Error destructor
address matters. Without it rustc specialized the call to pass the word
at +8 instead of its address, changing byte 223 of the parent.

Eight helper bodies are excluded from credit. Their compiled lengths,
masked comparisons and unwind agree, including the request and batch
result destructors at 0x2dd99f0 and 0x2ddd5b0. In the earlier isolated
two-function experiment, the former compiled to 282 bytes versus 121.
The parent build recovers 121. Helper call placement beyond the three
listed bodies, the raw table drop, indirect future destructor, PLT and
allocator implementations remain outside scope. No full component, ELF
or gate claim. Can the 830-byte outer request drop at 0x2dfcbc0 be
reproduced with these three cancellation paths?
