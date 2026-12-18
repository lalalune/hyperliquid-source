# RE-012 #3927 · Do the alerter's two I/O paths match in one build?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3e8a20e681efdd33ee540fdb939c2133bc1220be. Static ELF VAs.
This comparison covers both wrappers and selected callees reached from
0x5a69e60. It does not establish the complete alerter.

## Reproduce

Run from the repository root with fresh output paths. [build.sh](build.sh)
uses the MIT [listing roots](../listing/roots.rs), [probe](../probe),
vendored anyhow 1.0.86 and offline locked dependencies. Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), release ThinLTO,
overflow checks, 12 base codegen units. Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. Neither executable is run.

```sh
set -eu
p=research/work-items/RE-012-node115-node-time-lock-directory
q=$p/reader
bash "$p/listing/build.sh" work/r73A
for d in work/reader73A work/reader73B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/reader.py" work/reader73A work/reader73B work/r73A >work/reader-check73
    cmp "$q/offline.log" work/reader-check73
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The [line-count study](../../RE-009-node115-abci-line-count-watch/README.md)
matched the reader separately. The [listing comparison](../listing/README.md)
placed the enumeration failure chain. Keeping that source, adding
`-C llvm-args=-import-instr-limit=250` to the saved-object build places
both paths together. This is a sufficient build setting, not an inference
about the original flags. The default build's 259-byte reader and relocation
records agree with the [earlier negative](../bypass/records.json). It has
a near overflow branch at +0x35 and repeats the length test at +0x5d.
The 252-byte form has a short branch and uses the existing flags for the
zero-length case. The conversion call field moves from +206 to +199.

* 0x5a69f8e uses slot 0x64e09d0. The full 203-byte wrapper at 0x15021d0
  still calls 0x14cc980 on failure. [listing.py](../listing/listing.py)
  checks the constructor, table, normal drop and partial cleanup.
* 0x5a6a1f1 uses 0x64e09d8 to reach 0x1502320..0x150241c.
  FDE 0x104b09c references LSDA 0x175c50. The reader calls the filesystem
  helper via 0x64e09c0, then on success trims both ends via the +64 field
  to 0x150caf0..0x150cd87. This 663-byte body has two references to
  0x64dfc30, resolving to 0x479266. The copy uses 0x64df508, a dynamic
  GLOB_DAT relocation for memcpy. The runtime implementation is unknown.
* The failure branch reaches 0x1502420..0x1502493 (LSDA 0x175c64).
  The diagnostic at 0x431545, message constructor at 0x14cc590 and
  table 0x63fa198 identify the owned message drop 0x14cb790. Both
  cleanup fields +75 and +97 in the error closure bind to 0x150c590.
  Its unplaced bytes equal 0x14c4d00's object bytes. Their incoming
  symbols and placed targets differ. Each ELF extent appears once.

## Implementation and comparison

[reader.py](reader.py) replays the alerter routes and checks the selected
STT_FUNC bodies against unique unwind extents. [records.json](records.json)
contains both byte strings, typed field offsets, names, destinations,
decoded CFI, LSDA bytes, dispatch slots and unmatched objects. [offline.log](offline.log)
records the per-function counts. The two builds agree. Of 2,626 bytes
in 16 complete functions, 2,326 agree raw, zero functions agree raw,
and all 2,306 bytes outside 80 four-byte relocation fields agree.
PC32, PLT32 and GOTPCREL placement uses the decoded destination minus
field VA minus four. All 2,626 bytes then agree. No instruction masking.
Controls reject one flipped bit at every byte, each destination shifted
by one, shortened and extended bodies, swapped message and I/O table
entries, a redirected error conversion and the default reader.

## Results and limitations

These comparisons overlap prior packets. No new registry or gate credit.
Success collectors 0x15b5b00 and 0x15b59e0 are still 1,381 vs 242 and
1,336 vs 274 bytes. Other callees, Unicode table contents, final linkage,
full unwind data and the 2,005-byte alerter remain open. Next test
whether the projection at 0x1540a40 separates collection from sorting
in the same build.
