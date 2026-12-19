# RE-009 #3910 · What releases system transactions after a block write?

Storage, Linux x86-64 node #115, ELF virtual addresses, static analysis.
Target artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 3cacac2966. One rust-alloc dependency registration.
No first-party credit or acceptance change.

## Evidence

The [archive forwarder](../RE-009-i3910-archive-forward/) submits the
block through 0x5828a30..0x5828f7b. Both 0x5828eb9 and 0x5828f68 call
0x57e3180. At 0x57e31db this row destructor addresses the vector at
+0x390. Call 0x57e31e5 reaches 0x5b4df60..0x5b4e10f (FDE 0x13bd1b8).
The caller releases capacity times 288 bytes at 0x57e3203. On unwind
0x57e33c4 reaches wrapper 0x57e52c0, which calls the same vector
function at 0x57e52c7. The compiled wrapper explicitly names
Vec<SystemTxWire>. Its +8 relocation and that of the rebuilt checked
row at +0x41 name the same alloc specialization.

The earlier [read cleanup](../RE-009-i3910-archive-cleanup/) needed
173 bytes for its vector operation. Here the 431-byte version inlines
receipt cleanup. The transaction call at 0x5b4dfc4 precedes a niche
test at +0xe0 within each 0x120-byte element. A present receipt can
own logs spaced 80 bytes apart. At 0x5b4e00b the payload at log +48
is passed through vtable slot +32. The topic buffer is released via
0x64df4a0 with capacity scaled by 32. A transaction unwind calls
the optional receipt destructor at 0x5b4e084. A log unwind drops
the remaining logs via 0x5b4e0ad. Both reach the remaining element
loop using 0x5b20f70 at 0x5b4e0ef.

## Implementation and comparison

[build.sh](build.sh) retains post-ThinLTO objects from the unchanged
[archive value probe](../RE-009-node115-archive-value-ownership/),
its locked bytes 1.11.1 and the MIT archive types in
[src/node115-db/archive-block](../../../src/node115-db/archive-block/).
The release profile enables overflow checks. Empty RocksDB and Snappy
archives and unresolved linker references allow code extraction only.
Neither the probe nor any captured program runs.

[census.py](census.py) reuses the read cleanup comparator. It follows
the Rust wrapper's actual relocation to the vector symbol and checks
its STT_FUNC size against the complete FDE. [census.json](census.json)
records direct edges, symbols, both copies and the extent negatives.
The unplaced [object bytes](bodies.bin) match 394/431 raw and 387/387
outside five PLT32 and six GOTPCREL four-byte fields with addend −4.
Both builds yield the same body. The CIE personality points via
0x64efa28 to 0x5cad7b0. CFI and all 48 exception bytes at 0x3f6388 agree.

The registered source retains the zero relocation operands. A separate
placement check uses the item destructor's own transaction, receipt and
log calls and the known item addresses. The item address itself is an
observed binding. The runtime destinations are checked against the GOT
and PLT. All 431 bytes agree after S + A − P. The same build also
matches the wrapper, item, optional receipt and log outside their RELA
fields and after placement, including the corresponding unwind records.
These are checks on previously compared extents.

Only two indexed FDEs fit the vector mask. The peer at 0x3da4d20
matches 387/431 raw and uses a distinct set of four direct callees.
Its 0x3fbb420 caller and 0x3f43800 wrapper confirm the same structure,
but ownership outside this write path remains open. It gets no row.
For each copy the verifier rejects the other item's address, each
single-byte flip, all eleven one-byte destination shifts, truncation
and a shifted start. [offline.log](offline.log) gives the raw results.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, GNU binutils 2.42, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, libclang and the locked dependencies cached locally.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-system-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/system-drop-$i
    python3 -B "$p/census.py" work/system-drop-$i >work/system-drop-$i.log
    cmp "$p/offline.log" work/system-drop-$i.log
done
```

Capture used --write and then --register followed by make catalogue.
The first build also linked once before saving temporaries. The
transaction function is 644 versus 637 bytes and the checked row is
479 versus 620. No aligned metric for either. Exact dynamic payload
implementations, the recursive dependency graph and full storage extent
remain unresolved. Next isolate inlining of the two vector releases and
the precompile map in 0x57e3180.
