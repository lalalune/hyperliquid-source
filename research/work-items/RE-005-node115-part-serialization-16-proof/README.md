# RE-005 #3907 field1-5 standalone slow reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on 5b43092ef2a0c940c8779189425159777cd00627 with the accompanying source diff.
The assigned crate has one no_std unit, lib.rs, and no Cargo dependencies.
Its former private slow method took the enclosing Reader and could only
decode little-endian inputs of at most eight bytes through read_u64.
The new slice helper exposes the separate selector and can complete marker
253. Reader still owns charging and fast dispatch. No new registered window
is proposed. The catalogue already includes both callers and the helper
(node115-fp-w4-5822710). The seed search found no matching start strings.

## Observations

The verifier reads signed PC-relative FDE starts and spans from .eh_frame,
checks direct branch destinations against instruction boundaries, follows
the four signed offsets at 0x935c34 and resolves the two RELATIVE slots.
See offline.log for focused disassembly and xrefs. Both 229-byte wrappers
branch on length <= 8, add 16 to the state pointer, zero edx and call
through 0x64e7f80. The 316-byte callee updates the cursor pair before
dispatch. Its 251/252/253 entries compare the original length against
3/5/9 and subtract that length from the required total on shortfall.
On success it rotates cx by eight or byte-swaps eax/rax. Each test dl,dl
selects the original load via cmove on zero. Marker 254 and the default
255 call via 0x64e7f78 with (5,4) and (5,12). The 14-byte constructor
stores tag 3 and the two low argument bytes at offsets 0, 1 and 2.

## Interpretation and limits

Treating dl as an unsigned selector models the observed machine predicate.
No nonzero caller or valid upstream Rust discriminant beyond zero is claimed.
A 253 prefix with seven payload bytes consumes just the prefix and needs
one byte. With eight it consumes nine and selects the requested byte order.
Those full-width slow successes cannot occur through these two wrappers.
The comparison uses statically recovered widths and hand-interpreted
tag, length and cursor rules, with a fixed asymmetric payload, all markers,
lengths 0 through 10 and selectors 0, 1, 2, 128 and 255. The unit test
covers all selector bytes at three length boundaries for each payload width.
Only independently built Rust runs. No ABI, compiler identity, full CFG
equivalence, complete codec or gate advancement is claimed.

An early verifier assumed adjacency of rol and test, overlooking the
intervening length update. It now checks that add. The mutation offset
also accounts for the REX prefix. The retained negative case changes the
actual in-memory cmove opcode to cmovne and requires a polarity rejection.

## Offline replay from repository root

```sh
p=research/work-items/RE-005-node115-part-serialization-16-proof
s=src/node115-field1-5-varint-reader
mkdir -p work
make doctor
make verify
for mode in '' --release; do
  cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/16target $mode
done
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml --check
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/16target --all-targets -- -D warnings
python3 $p/verify.py >work/16replay
diff -u $p/offline.log work/16replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The probe uses rustc +1.95.0 directly with edition 2024 and -O.
The log records tool versions, source hash, sample rows and comparison count.
