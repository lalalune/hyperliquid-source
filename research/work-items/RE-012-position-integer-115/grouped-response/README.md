# RE-012 #3921 grouped response and two tier selections

Info API on Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3851d61d174b2b35db327c796b68072f9ae0c8fe. Independent MIT
src/node115-position-integer/grouped.rs connects the flat candidate
continuation to a raw position and complete logical response fields.
Previously only the direct producer accepted this prefix. The existing
tier_binding.rs descriptor lookup is now public for the earlier call.

## Reproduce

From root, Python 3.12 with Capstone, GNU binutils and Rust 1.95.
Exact versions, original ELF VA records and hashes in offline.log.
Direct edition 2021 rlibs from existing sources, unchanged Cargo.lock.
Only independent Rust runs with synthetic inputs.

    p=research/work-items/RE-012-position-integer-115
    python3 "$p/grouped-response/check.py" | cmp - "$p/grouped-response/offline.log"
    for n in tier-binding direct-response; do
      python3 "$p/$n/check.py" >"work/$n-3921.log"
      diff "$p/$n/offline.log" "work/$n-3921.log"
    done
    rustc --edition 2021 --test src/node115-position-integer/lib.rs -o work/prefix3921 && work/prefix3921
    cargo test --locked --offline --manifest-path src/node115-risk-candidate-scan/Cargo.toml --target-dir work/scan3921-tests

The two diffs each report only the tier_binding.rs SHA change from
26ddf44566afbe5f6c41ea96a37d261b8dfd254d25e6d61612468ed507edf955
to e4081b704fc03836f004d4bd39be6d8cadd707a4f4815492ff261a7c83ac0795.
See replay.log for input and replay log digests and negative results.
Historical logs retained. Updated the one live manifest after replay.
Two prefix and six risk tests passed. Mutation builds intentionally
leave some variables unused.

## Evidence

Calls at 0x2371089 and 0x23712df target [0x2c7fd80,0x2c80666).
All 486 instruction addresses and bytes match ../owner.capstone.tsv
(text VA minus 4096). The grouped arm selects context R14 using stride
0x510. That context goes to RCX at 0x2c8012f and then RSI at
0x2f06428. The position R13 supplies RDI. Its +56 dword goes to
EDX at 0x2f0641d. The later call at 0x2c80205 again uses R14
and the same dword. Both resolve via 0x64e6dc0 to 0x3c43150.
Thus missing metadata stops before candidate arithmetic. See
../grouped-flat for adjustment and scan access ordering and
../tier-binding for selection. RAX and XMM0 from the scan supply
output +16/+24 on success. Only a present candidate defines payload.

The first upper bound always includes abs(signed product). In the
second lookup R15 at 0x2c8014f is 0x7ffffffffffffffe. Unsigned
above or multiplication overflow selects unbounded via 0x2c80230.
Consequently even on signed-product success, the last range byte
can come from a different row than the adjustment. A synthetic key
of u64::MAX with byte 79 separates the cases in 72 normal responses.

## Implementation and comparison

The driver packs raw positions, wrapped physical allocations and both
global and outer map descriptors. The static oracle decodes field
offsets from the ELF, imports the sibling linear scan oracle and
uses target tables and arbitrary precision integers. Both builds
agree on 12096/12096 results including 428 hits, 292 normal misses
and 1344 empty. Compared all defined numeric bits, entry and
candidate presence, tag, divisor, name bytes, decimals, range and
ordered stops. All nine compiled mutations differ, including 120
differences without the tag-zero word and 428 without the candidate.

## Results and limitations

Requires stable group-specific assets and tiers, resolved helper
words, canonical flat storage and returning diagnostics. Tree stop
marks an unsupported inner table. Invalid snapshots are host errors.
No native pointers, padding, serialization, allocation failure test,
compiled window comparison, normalization, registration or gate.
Next use a single validated inner tree for both candidate collection
and final predecessor selection including internal separators.
