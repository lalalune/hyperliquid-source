# RE-001 #3929 · Which keys does the exchange collect at 0x22bea80?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4256faeeea. Static comparison of one rust-alloc dependency
allocated to exchange. All addresses are ELF VAs.

## Observations

Empty-attribution S3 row 17029 spans [0x22bea80,0x22bf19d), one complete
FDE with LSDA 0x2097fc. Caller 0x2c57e90 reads state +0x398 at 0x2c58021.
It multiplies by 168 at 0x2c580bf, copies 20 bytes from RBX to stack
+0x78 at 0x2c58114 and passes stack +0x30 to the collector at 0x2c58133.
At 0x2c58143 it calls 0x243eea0 on the result before testing the count.
A nonzero count there leads to store 0x166. The verifier checks the
call from the caller FDE and pins these instruction spans in census.json.

The 96-byte input consists of a 72-byte iterator and a captured address
with padding. Tag 2 walks two spans with 168-byte stride. The other path
calls 0x2390650 at 0x22befd3 and 0x22bee53. The key is the first qword.
The first comparison checks 20 bytes at row +80 and the second checks
20 at +100, corresponding to value offsets +72 and +92 on the tree path.
Either match emits that key once. The [signer guard analysis](../RE-010-i11358-signer-guards/)
identifies this map as SpotMeta ta2 and suggests quote token IDs.
The [account predicate](../RE-001-node115-residual-account-predicate/)
checks a different field at value +112. The two roles here remain unknown.

No hits produce an empty set. A first hit allocates 32 bytes for four
keys. Full capacity calls 0x231e050. The singleton skips sorting, 2–20
use unsigned insertion sort and 21 or more use slot 0x64e4e28 pointing
to 0x36f9560. The final builder is 0x243c6d0.

## Implementation and limits

probe.rs uses layout representatives and two explicit success branches.
The logically equivalent experiment with a single disjunction over
copied fields produced 1,849 bytes. Removing the retained vote sort
gives a 371-byte control. The [round build](../RE-001-round-22bc500/build.sh)
supplies the address type and L1Map iterator. The [slab comparison](../RE-001-node115-slab-oid-sets/)
supplies the basis for the verifier and u64 sort context.

Two links agree on the complete BTreeSet::from_iter symbol and .text hash.
1,785/1,821 bytes match raw and 1,781/1,781 outside ten four-byte
.rela.text PLT32 and GOTPCREL operands. census.json records raw differences,
each destination, slot, addend and symbol. CIE and FDE agree after placement
and trailing CFI nop normalization, as do the LSDA header and 29-byte
call-site table. Removing any field fails. All 1,835 single-bit source,
target displacement and extent controls fail as expected.

The probe inserts a five-byte tail jump to BTreeMap::Iter::next. That
iterator matches 536/552 raw and the builder 209/228, both equal outside
fields. Reserve measures 117 versus 142 bytes and the large sort 296
versus 277. No helper credit. Nested references, allocator integration,
exact application types, indirect callers and whole-ELF placement remain
open. No vtable access observed. No gate change. Next trace the second
set passed to 0x243eea0 to distinguish its contribution to the refusal.

## Replay

Run at repository root on Linux x86-64 with rustc 1.95.0, cached locked
dependencies, Python 3.12, Capstone 5 and pyelftools. The final link uses
ten codegen units, opt-level 3, checked overflow, ThinLTO and --emit-relocs.
Neither ELF runs.

```sh
p=research/work-items/RE-001-node115-quote-token-set
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" > work/quote-token-set.log
diff -u "$p/offline.log" work/quote-token-set.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate and --register followed by make catalogue for initial registration.
