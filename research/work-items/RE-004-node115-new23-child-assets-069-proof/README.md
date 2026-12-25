# RE-004 #3908 · Which token_to_genesis values reach token_genesis_ser?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
Worker new23-child-assets-069. All addresses are ELF VAs, ends exclusive.
This packet adds the static verifier, its stable stdout and manifest alongside
this report. No implementation, coverage or gate changes.

## Observations

The [sequence packet](../RE-002-i3929-l1map-rmp-sequences/) used model 38
with stand-in VVt1 values. Its two serialize relocations at +899 and +1292
in 0x2216e70 were still masked. The [assets child](../RE-004-i3916-assets-token-genesis-ser-mod/)
matched 0x2759150 independently. Following the direct E8 xref at 0x221737b
back through 0x2d5610b and 0x22e6a13 identifies the field and the dispatch.

* In 0x22e6790 the named branch passes 16 bytes at 0x454320 to write_str.
  The successful and unnamed paths converge at 0x22e6a06 on input +0x4f0.
  This is token_to_genesis. The map wrapper 0x2d56030 passes an iterator
  at rsp+8. Tag 2 uses two ranges, each scaled by 3 then shifted left 5.
  The sequence divides each byte span by 32 and multiplies by the inverse
  of 3 modulo 2^64. For valid 96-byte rows this yields the two row counts.
  The other path loads the count at iterator +64.
* At 0x2216ed0 the high 32 bits determine ZF. Only moves intervene before
  jne at 0x2216f0f. The small path stores 1<<63 and the large path stores
  128 at rsp+0x90. The comparison at 0x22170a2 separates the pair writers.
  For ring rows rbx points to the key and r12 to row+8. Tree next at
  0x2385d50 supplies the corresponding pointers via rax and rdx.
* Through 0xffffffff rows the key is loaded by value before 0x2293c30
  and reaches write_uint at 0x25e9c70. The value goes via 0x22171f2 to
  0x2758bb0. Starting at 0x100000000 rows the key is passed by reference
  to 0x2296160, dereferenced at 0x229622f and sent to 0x25e9f10.
  **The value goes via 0x221737b to 0x2759150 on this buffered branch.**
  Both value calls pass r12 in rsi and r13 in rdx.
* The [peer](../RE-004-i3908-assets-rmp-serializers-wave3/) labelled SpotGenesis
  uses three write_str slices. The owned writer uses overlapping stores.
  Both yield user_balances, existing_token_balances and blacklist_users,
  with corresponding input offsets 0, 32 and 64. These agree with the
  declaration in src/node115-assets-token-genesis-ser-mod/l/src/tokgen.rs.
  The relevant build edge is serde 1.0.229 Serialize through rmp-serde
  1.3.0 with rmp 0.8.14 writers. No serde_json edge is established here.

Owners of the two outer bodies: risk, not abci as first recorded here. 0x22e6790 writes the fields
of SpotClearinghouse (meta, user_states, token_to_genesis at +0x4f0, token_to_max_supply at +0x510),
a type of l1/src/spot_clearinghouse/, and 0x22e6a13 is the only call of 0x2d56030.

## Comparison and limits

[Raw replay](offline.log) checks 11 catalogue entries against actual .eh_frame
FDEs and target hashes. For the original unplaced sequence body 93/2120
bytes differ within 27 four-byte relocation fields. The prior placed
comparison leaves 15 differing bytes across five PLT32 fields (20 bytes).
All five destinations are logged. The two value operands account for six
differing bytes in eight field bytes. The child has 44/1083 differing bytes
in 11 fields. No bytes are rewritten or newly credited. The verifier compares
the archived rustc 1.95.0 bodies.bin inputs, excluding only recorded field
ranges for the outside-difference test. It does not rebuild or link them.

Inference for coordinator review: annotate the two sequence value edges as
borrowed and owned writers for the same token_to_genesis row schema.
This does not establish original Rust names, crate identity, or symbol
equivalence of the stand-ins. No new window is proposed. The CFG check
constrains first-row branches using the observed tag and capacity, assumes
valid iterators and successful allocation/serialization, and stops at the
value calls. It does not simulate execution, prove later iterations or
unwind behavior, or show that such large maps occur. Further work could
bound reachable counts from the map producers.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7 x86-64 detail mode, pyelftools 0.32.
Uses work/index/node-115-fde.tsv to locate FDEs. No captured program ran.

```sh
p=research/work-items/RE-004-node115-new23-child-assets-069-proof
python3 "$p/verify.py" >work/069-replay.log
cmp "$p/offline.log" work/069-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The verifier checks both layouts at four counts, then rejects a corrupted
shift and a misdirected call in disposable decoder inputs after hashing.
`make doctor` passed. `make verify` stopped in verify_packets on an unrelated
digest mismatch for src/exchange/src/perp_trade_limits.rs at the tested base.
On ad6844e07f14ab6dfd197ca8284240c0fc5a440e it flagged src/evm-rpc/src/handlers.rs.
Before the checkout refreshed, 989d665b6bf56d0d1cff0bdaa12b744fb720b766
also failed on src/node115-frame-stream/src/lib.rs. None of these files was changed.
