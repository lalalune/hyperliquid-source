# RE-011 #3922 · Which inputs does the eth_call cleanup own?

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ab552c5524 with the sibling RE-011-i3922-eth-call-visitor packet.
The server macro probe and lock come from RE-011-i3922-evm-rpc-server-macro.
New test code is MIT. Published crates retain their licenses. Static comparison
only. No captured or compiled program was run. No gate change.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM 22.1.2),
binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The vendor cache must contain the locked dependencies. Use fresh build paths.

```sh
set -e
p=research/work-items/RE-011-i3922-input-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-evm-rpc-server-macro/Cargo.toml
for d in work/drop-a work/drop-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/drops.py" work/drop-a work/drop-b >work/drops.log
cmp "$p/offline.log" work/drops.log
for a in 1db10c0 2aad690; do
  objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+516)) artifacts/node/115/hl-node
done
```

The two measured builds were work/extra8a and work/extra8b. The first
reused the prior visitor's offline vendor directory via a symlink. The
second vendored afresh. Both compiled from separate target directories
with the same checked Rust input and lock. The script uses jsonrpsee
0.26.1, alloy-rpc-types-eth 2.1.1, serde_json 1.0.152, ThinLTO, 16 CGUs,
optimization level 3, overflow checks and saved objects. Both runs must
give identical compiler bytes, graph hashes and comparison records.
Use --write to refresh drops.bin and records.json. The optional --register
uses the existing shard tool after checking all registered intervals.

## Observations

All addresses are ELF VAs. offline.log lists the checked direct calls
and the half-open FDE ranges. records.json includes the CIE, FDE, LSDA,
landing pads, filters, raw differences, hashes and individual RELAs.
The frame check also compares CFA programs and personality. The call
search is bounded to the indicated caller frames.

The poll at 0x2d087e0 calls 0x1d74100, which calls the named reader at
0x1f82690 and the cleanup at 0x1db10c0. The reader calls this cleanup
directly at 0x1f833cc and reaches it through four calls to the Result
destructor at 0x1db23a0. Its tail jump at 0x1db23e5 targets 0x1db10c0.
The 101-byte Result body also compares (77 raw bytes, two LSDA rows).
It already has a registration with another type label. No additional
credit or global type reassignment follows from this comparison.

| Start | Compiler model | Bytes | Raw equal | Fields | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x1db10c0 | eth_call ParamsObject | 516 | 477 | 11 | 5 |
| 0x1d96d90 | optional boxed BlockOverrides, reader | 215 | 200 | 4 | 2 |
| 0x2ddb520 | same body, poll | 215 | 199 | 4 | 2 |
| 0x29e20e0 | same body, handler | 215 | 199 | 4 | 2 |
| 0x2a98b50 | same body, tuple cleanup | 215 | 199 | 4 | 2 |
| 0x2aad690 | request, state and block overrides | 516 | 473 | 11 | 5 |
| 0x2aad8f0 | request and state override | 298 | 275 | 6 | 4 |

## Inference and controls

The four-field object includes the optional block selector. Its state
map begins at +0x208 and the boxed override pointer is at +0x230.
Comparing that body at 0x2aad690 fails at 14 unmasked bytes. The latter
reads the corresponding fields at +0x1e0 and +0x208. Retaining the Rust
drop function for a tuple without the selector reproduces that layout.
The second tuple omits the block overrides too. It matches the cleanup
called at 0x2ac5deb. These are layout and destructor models. They do
not uniquely identify the enclosing closures or prove which RPC was
running. Only the generated ParamsObject is counted as first-party.
The six other extents carry the vendored dependency tag.

Seven disjoint targets use four distinct compiler bodies (1,545 bytes).
The four boxed copies share source offset 516. All seven match outside
44 four-byte PLT32/GOTPCREL fields (2,014/2,014). Raw equality is
2,022/2,190 with zero fully raw-equal bodies. No call operand is placed
in drops.bin. The checks reject a shortened FDE, changed opcode and
missing relocation. Redirecting each field passes masking but fails
the separate destination comparison.

## Remaining gaps

Of the 44 direct references, 12 compare recursively, 24 allocator or
unwind references have known destinations but open implementations,
and eight lead to differing compiler bodies. Six call the 938-byte
iterator at 0x2444fa0 (942 compiled). Two tuple destructors select a
513-byte local TransactionRequest drop against 474 at 0x2ac0c20.
An independent instance in the same build matches those 474 bytes.
Its graph record is separate, preserving the actual child failures.
The full request map at 0x1e26230 is 11,373 bytes against 11,359 compiled.
Its two incoming calls and both complete hashes are retained. No credit
for the map or extra helper instances. Link placement, transitive data,
vtables, unrelated handlers and the complete denominator remain open.
Next isolate why the tuple CGU inlines more request cleanup than the
reader CGU and check the enclosing 0x2a93550 permit release.
