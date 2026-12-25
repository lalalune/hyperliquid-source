# RE-010 #3924 claimRewards backend preparation

Action-dispatch on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 385596de8e3831d8d1c0ac583192e4671a04d5b3 the rolling writer handed
the name to an opaque builder. Independent MIT LedgerBackend::prepare
in src/node115-claim-rewards/writer.rs models the constructor, including
the order in which a failure can interrupt replacement.

## Reproduce

From the root on Linux x86-64 with the crate lockfile, rustc 1.95.0,
Python and Capstone versions in static.log. Only independent Rust runs.
tests.log records offline Cargo output with checkout paths removed.

~~~sh
set -eo pipefail
d=research/work-items/RE-010-node115-claim-rewards-source
c=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare; do
  python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $d/backend-prepare/MANIFEST.sha256
~~~

## Evidence

ELF VAs and raw bytes in static.log. The complete 342-byte FDE
[0x14c3b30,0x14c3c86) passes name pointer and length directly to
0x15020f0. The latter's full hash matches the already registered
node115-fp-storage-checkpoint-parent-15020f0. Nonzero returns reach
the unwrap error at 0x14c3bc7. Success retains the three original
name words, sets +24 to the high-bit niche, reads the lazy double
via 0x64efce0 into +56, then clears the word at +64. Only then does
the caller at 0x4e3c66c dispose of the previous slot and copy 80 bytes.
The niche test in the next access at 0x14c3950 and the interval and
date interpretation from RE-008-abci-step-observer-flush-115 motivate
the optional buffer and timestamp. The projection leaves inactive bytes
unspecified. The interval provider owns lazy initialization and caching.

## Results and limitations

25 tests per profile including failed rotation and retry. Both builds
match 2048/2048 static model traces each across two preparation results
and 1024 synthetic interval bit patterns. Changing the buffer sentinel or
initial date each breaks 1024 traces. Reversing the error branch breaks
2048. No filesystem, environment, actual lazy initialization, panic
payload, cleanup equivalence, layout or compiled identity claim. No masks,
registration or gate proposed. Next reconstruct the first buffer access
through 0x4e3c716.
