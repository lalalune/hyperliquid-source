# RE-010 #3914 · Two outer readers for downstream NonceSet on #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `dbfef03b4128120ac8ef111e7b7d9f4e9839f319`.

## Boundary

`src/l1-shared/identity/nonce_set_downstream/app/Cargo.toml` links
`tikv-jemallocator` and `l1sh_user`. Its main black-boxes a one-byte
0x80 input. The user crate's Holder with a u64 map and vector drives
instantiation. Neither the probe nor Holder establishes the production caller.
The [existing match](../RE-010-node115-l1-shared-nonce-set-byte-matches/README.md)
and the two catalogue target body hashes identify the 353-byte adapters.
Following direct rel32 references back from those bodies gives these two
additional callers. All addresses are linked VAs.

| Caller FDE (exclusive end) | First call → reader | Second call → matched decoder | NonceSetDe provider |
|---|---|---|---|
| 0x1b27f60..0x1b28c7b | 0x1b28174 → 0x1a03ff0 | 0x1b28465 → 0x2923c30 | 0x17ca720 |
| 0x4bbfaa0..0x4bc07bb | 0x4bbfcb4 → 0x4981a70 | 0x4bbffa5 → 0x5b07c50 | 0x47c1ba0 |

## Observations

Replay parses eight actual .eh_frame entries and decodes each entire caller
to establish instruction boundaries. It walks one 223-instruction path per
caller from entry through ret, following direct branches and assuming normal
call returns. The path selects the uncached marker read with byte 0x92,
sufficient depth and successful field reads. The low nibble becomes EBP.
In copy A, 0x1b28143 and 0x1b2814b install a pointer to stack +0x130 and
length 20. Tag 9 continues. Count 1 skips the nonce call. The reader pointer
saved at +0x148 goes back into RSI, with RDI pointing at +0xa0 for the
second result. Its tag byte must be zero on this path. NEG on the first
payload word followed by JO excludes 0x8000000000000000. Count must equal
two at 0x1b28839 for the observed packing path.

The verifier labels the 20 buffer bytes after the first call and 32 bytes
at nonce result +8 after the second. It traces moves and byte shifts,
discarding volatile register origins at the second call. The four final
16-byte stores yield a zero qword at +0, the 20 bytes in order at +8,
and all four nonce words in order at +32. Bytes +28..+31 are unclassified.
The same checks run separately on copy B. No relocation mask is applied.

## Inference and limits

This supports a MessagePack pair with a 20-byte first field and NonceSet
second. An account address is plausible. Its type, enclosing collection,
and which subsystem uses each copy remain open. Byte origins begin at
callee outputs under the normal ABI and disjoint output, stack and reader
assumption. This is a selected CFG path with explicit branch choices, not
a satisfiability proof, enumeration of indirect calls, or validation of
the first reader's wire grammar. No captured code ran. Neither 3,355-byte
caller overlaps a registered window in the base catalogue. Both are leads
for future source comparison. No new byte credit or gate is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32.
From repository root run the following on the packet commit.

```sh
p=research/work-items/RE-010-node115-nested-l1-shared-017-proof
make doctor
make verify
python3 "$p/replay.py" >work/017-replay.log
cmp "$p/offline.log" work/017-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Both paths preserve 52 labeled bytes. For each caller
the verifier flips bit 3 of the low call displacement byte and separately
of the first nonce staging store displacement (+0x110 to +0x118).
The in-memory mutations bypass the initial digest check and must fail
the callee and payload checks respectively.

Runtime logs: [Static replay and four rejection results](offline.log).
