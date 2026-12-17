# RE-010 #3925 vaults — transfer result stores and ledger effects

MIT. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 775f121215acd3bd033eb30ddea65eb4a156d0e5.

## Evidence

Change types: non-ui

Proof of change: admission and settlement previously exposed separate
calls and returned logical codes or an f64. Transfer::execute_indexed
in src/node115-vault-weight-update/lib.rs uses one state for both.
Normal returns write the observed little-endian prefix. A failure
during conversion stays distinct from a returned rejection. No clearing
of the output before admission or rollback of prior movements.

Runtime logs: offline.log includes static ELF VA bytes for the transfer
FDE [0x44ae810,0x44af2e1) and nested availability/index evidence.
For example 0x44aec34 stores 0x2d at +16 and 0x44aec3a writes the
failure word. At 0x44aefce and 0x44aefe5 the success path writes all
20 vault bytes. 0x44aefd8 converts the signed amount and 0x44aefdd
divides by one million. 0x44aeff2 subtracts 21 from the failure tag
before the last two stores. The caller returns the destination in RAX.
36 is the minimum prefix covering those writes, not a size claim.

Test results: 1024/1024 at rustc opt-level 0 and 3. Compare all 48
prefilled bytes, negative stop, log 0x34, aggregate, both starts,
membership count and the source's 40 non-ratio bytes. 186 accepted,
48 negative stops and 790 rejections spanning 2, 9, 0x16, 0x17 and
0x2d. Clearing the unused amount changes 788 cases. Losing the final
address dword or using the failure tag changes 186 each. Wrapping
the movement changes 34. tests.log gives source hashes, toolchain,
22 tests per profile and parent verification. make catalogue-check passed.

## Reproduce at repository root

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update
    p=$d/transfer-output
    s=src/node115-vault-weight-update
    for q in reserve-index transfer-output; do
      PYTHONPATH=tools python3 -Bu $d/$q/replay.py | sed 's/ *$//' | diff - $d/$q/offline.log
    done
    rustfmt --edition 2021 --check $s/lib.rs $p/probe.rs
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path $s/Cargo.toml -q; done
    python3 -B $d/verify.py
    sha256sum -c $p/MANIFEST.sha256

## Limits

The transfer evaluator uses the reserve-index capacity result for the
source, direct vault equity with empty stores and no children. Movement
arguments feed base-movements with canonical keys. The settlement hook
preserves both existing entries and their tails. Ratio updates, new
entry allocation, conversion stops, diagnostic ordering and unwinding
are outside this comparison. Only rebuilt Rust executes. No placement,
mask, byte registration or gate requested. Next test an initially missing
depositor through insertion and the caller's subsequent mutable lookup.
