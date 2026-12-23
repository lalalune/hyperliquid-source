# RE-012 #3911 | Which futures does the gossip RPC exchange own when it is dropped?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 85ee2db166. Static ELF comparison only. The model is compiled, never
linked or run, and no captured program was executed.

## Evidence

Five complete FDEs had no window on main. Ends are exclusive. Callers are examples, not a census.

| Function (names from the model) | Range | Bytes | Reached from |
| --- | --- | ---: | --- |
| exchange drop | 0x5a41000..0x5a411c7 | 455 | 0x5a3da50, 0x5a44390, 0x5a44990, poll 0x5a6a640 |
| connect retry drop | 0x5a4aa40..0x5a4ab5b | 283 | 0x5a410a8, poll 0x5a6a640 |
| frame read drop | 0x5958200..0x595836d | 365 | 0x5959059 and 0x5959104 in 0x5958ef0 |
| Stream::connect drop | 0x2caaf60..0x2cab071 | 273 | 0x2c8a3e4, 0x2ca40cb |
| tokio Box of worker Core drop | 0x4536b90..0x4536c62 | 210 | 0x452acb4, 0x452ae92 |

The exchange drop dispatches on the await point. One point releases a
pending connect retry at 0x5a4aa40, one a framed write and one a framed
read. The write and read arms go on to drop the stream at 0x5a50650. This
agrees with the state layout in the earlier
[exchange packet](../RE-012-node115-gossip-exchange-drops/), which had
no window for these bodies. The retry drop shows the retry loop owns the
connect future, its timer and the last error text.

## Implementation and comparison

[up](up/src) holds the stream, retry, codec and timeout model, [user](user/src)
the exchange and other callers of the same operations. The exchange dials
port 4002 through a retry that waits two seconds, writes a request and reads a
response bounded by the request kind. Vendored public crates come from
this repository. [build.sh](build.sh) builds twice with rustc 1.95.0,
thin LTO and overflow checks. [cc](cc) keeps the objects
instead of linking the target program.

    bash research/work-items/RE-012-i3911-exchange-future-drops/build.sh work/xa work/xb
    python3 -B research/work-items/RE-012-i3911-exchange-future-drops/compare.py work/xa work/xb

[compare.py](compare.py) requires equal extents, all bytes outside
the relocation fields, the unwind program and the LSDA call-site rows. Each
relocation symbol binds one to one with a target address, and import
names must agree. [records.json](records.json) lists the fields and
[rebuilt.bin](rebuilt.bin) is the unplaced compiler output.

| Start | Fixed bytes equal | Fields | Call sites |
| --- | ---: | ---: | ---: |
| 0x5a41000 | 399/399 | 14 | 7 |
| 0x5a4aa40 | 243/243 | 10 | 8 |
| 0x5958200 | 309/309 | 14 | 9 |
| 0x2caaf60 | 217/217 | 14 | 7 |
| 0x4536b90 | 166/166 | 11 | 5 |

Controls. Changing any one fixed byte is rejected. Other units of the same
build hold inlined copies of three of these drops with other extents
(565, 121, 62 and 259 bytes), so the partition into units matters.
[offline.log](offline.log) has the output.

## Callees

All callees of the exchange drop that the model builds agree with the node, including
0x5a4aa40, 0x5a462f0, 0x5a47120, 0x5a50650 and 0x5a59590. These callee
bodies differ in the model, so the call bindings rest on position and
one-to-one use, not on the callee body.

- 0x5a41f10 is 174 bytes in the node and 170 here.
- 0x5a52490 and its twin 0x59564d0 are 136 and 210.
- 0x26ead80 is 149 and 582.
- 0x2c96c90 is 209 and 173.

## Remaining gaps

- 0x2a9d0a0 has the same fixed bytes as 0x5a41000. It has no window here
  because copies are registered separately. Its retry
  callee 0x2aaece0 is 288 bytes. This model gives 283, which is the shape at
  0x5a4aa40. The difference is an unfolded check of an optional String.
- The exchange poll at 0x2b69d20 (4,479 bytes) compiles to 4,450 bytes
  here. 849 of 855 instructions agree in sequence and the one difference is
  the same check. No credit is taken for either.
- The polls at 0x5a6a640 and 0x2cb1eb0 are not compared. The build also
  gives the tokio timeout at 0x2b146a0, which main already covers in
  [another packet](../RE-002-node115-part-vendored-crates-13-tokio-timeout/).
- Names, module paths and the split into two crates are inferred.
- No raw or placed whole-binary match, gate or source-tree change.
