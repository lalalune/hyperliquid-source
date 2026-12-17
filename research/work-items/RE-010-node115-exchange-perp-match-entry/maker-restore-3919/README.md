# RE-010 #3919 · Perpetual builder in JSON state restore

Exchange, Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Integration base `3aab57fc392964a7fa1668323974b04fde21cbfe`.
Focused Cargo run at `f23384c8885e456b1f5c4b253f3173f466f3c4a2`.

**The JSON state codec can retain an occupied order's builder.** The writer
emits the optional object under `c.b`. On successful map restore, omission
and explicit null both yield the live maker absence marker. This resolves
the JSON question left by [live projection](../maker-projection-3919/).
The local engine still supplies `None` for its distinct OrderRow format
([baseline and focused tests](offline.log)). No source change or runtime
restart is involved.

## Evidence

[Static extraction](static.log) contains selected unmasked bytes, data,
relative tables and 33 direct call sites. Coordinates are linked ELF VAs.
The executable LOAD has file offset VA minus 0x1000. Tables and strings
here use file offset equal to VA. FDEs bound linear disassembly only.
The two ordered site lists in [trace.py](trace.py) follow these routes.

* From [state export](../../RE-009-abci-state-export-115/) at 0x422ef08,
  the keys at 0x3c13744, 0x3c2f520 and 0x420140a select `exchange`,
  `perp_dexs` (+0x1fa0) and `books`. Book +0x80 at 0x38cd9f7 supplies
  `bod`. The `e` array loop steps by 0x110. Tag 2 at 0x4219321 skips
  the occupied `o` branch. That branch calls 0x449a510 with the row.
  0x449a7a2 passes +0x20 under `c` through 0x44f44c0 to 0x449b200.
* 0x449b49c tests core +0x58. Signed overflow of zero minus the first
  word occurs only for H = 0x8000000000000000. The overflow arm through
  0x449b2e9 skips directly to the next key on success. Otherwise the
  one-byte key at 0x7d0bd7 is `b`. 0x4664793 bypasses the generic null
  writer and calls 0x36ae2c0 for a present value. Neither fee zero nor
  length zero triggers omission of this object.

| Builder offset | Row offset | Interpretation from writer and [live producer](../maker-builder-3919/) |
| --- | --- | --- |
| 0 | 0x78 | Share capacity or H |
| 8 | 0x80 | Share pointer |
| 0x10 | 0x88 | Count, zero skips only inner `s` at 0x36ae3c7 |
| 0x18 | 0x90 | Fee `f` |
| 0x20 | 0x98 | Recipient `b`, 20 input bytes at 0x36ae384 |

* [State load](../../RE-016-state-load-chain-115/) calls via slot
  0x64e9628 at 0x3c128a2. The relocated wrapper calls 0x422e410.
  The [JSON reader](../../RE-009-abci-state-read-115/) at 0x422e62e
  leads through the exchange map, books and slab array to 0x4219fcf
  (`BookOrder`), then 0x40261d9 (core). The core key reader 0x4451810
  sends both `b` and alias `i` to tag 6.
  Table 0x7bfd3c sends 6 to 0x3fe2e8a. Uppercase B misses the range.
  Seven-byte `builder` encounters the `limitPx` comparison and misses.
* 0x3fe2a71 initializes stack +0x38 to H+1 (unseen). A second recognized
  key after any successful value, including null, branches to duplicate
  field `b` at 0x3fe41aa. At map completion 0x3fe3555 converts unseen
  to H. The null scan in 0x451aca0 also stores H. Non-null takes
  `OrderBuilderInfo` at 0x451adad. H+1 returned here takes the error
  edge at 0x3fe3215. The inner map has missing-field exits for `b`
  and `f` and selects (0,8,0) for absent shares at 0x411e14d.
* On success 0x3fe31f3 saves the 56-byte result in stack +0x38,
  +0x60 and +0x260..+0x288 exclusive. The present path at 0x3fe36c5
  reloads the tail. 0x3fe35d2 writes the first word at +0x1d8 relative
  to core base +0x180. The 0xa8 tail copies include this field.
  0x4026cf8 copies the 0xb8 core to +0x2d0 in the row at +0x2b0.
  After the 0x110 copy to +0xc0, +0x138 becomes output +0x78 at
  0x4026bf3, followed by pointer and tail. The entry copies at
  0x421a068 and 0x421a02a and insertion at 0x38a5fc4 preserve this
  offset. Payload bytes behind H have no inferred meaning.

## Reproduce from repository root

```sh
make index fde-index
p=research/work-items/RE-010-node115-exchange-perp-match-entry/maker-restore-3919
python3 -B "$p/trace.py" >work/restore3919.log
cmp work/restore3919.log "$p/static.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=$PWD/work/re3919-target cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --test trading builder
```

Python 3.12.3, Capstone 4.0.2, GNU readelf/objdump 2.42. The extracted
offset and marker pairs agree. Shifting the offset eight bytes and
flipping one marker bit each break equality. These are static controls.
Three live-order Rust tests passed on stable 1.97.1 with dependency
warnings. They do not exercise persistence. No real fixtures, captured
execution, compiled comparison or gate claim. Call sites establish a
selected codec path only. Full parent validation, later state changes,
actual restart selection and share element codecs remain open. Next
trace the separate RMP calls at 0x422ee82 and 0x422e6aa.
