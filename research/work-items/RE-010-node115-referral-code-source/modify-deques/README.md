# RE-010 #3924 · Vacant modify in paired deques

Action-dispatch, Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 17c6d8c225173529fd31738ddc9260ec1d8ae6b8 had logical modify only
and no physical entry point (before.log, probe compiled on stdin).
Independent src/node115-referral-code/index/insert.rs SHA-256
1d87fa8882404530b30caae79ac8288d5f7a49a0aecf41dadb003e110b448062.

## Evidence

offline.log records ELF VAs (file offset VA minus 4096), readelf FDE,
bytes and selected branches. Nonzero mode falls through 3c193fa to
the unsigned byte-length check before any reward lookup. The address
miss at 3c19429 joins 3c1967f directly. A code hit returns a7, otherwise
r9 via rbx and r13 reaches rsp+1d8 on both empty and allocated paths,
72 bytes into the value at rsp+190. See vacant-rows for the stack copies
and deque-registration for insertion callees at 4548960 and 45479a0.
This is the inner status, without the registration wrapper's 158 error.
Only the reconstructed Rust executes. No authorization modeled.

## Reproduce

Root, Python 3.12.3, rustc 1.95.0 --edition=2021 -O through volume-deque,
Capstone and GNU readelf versions in offline.log. Unchanged Cargo.lock.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in deque-registration full-deque initial-deques modify-deques; do
  python3 $p/$k/replay.py | sed 's/ *$//' | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

64/64 paired snapshots including all copied bytes and high quotas match
the initial-deques sorted list oracle plus target quota displacement.
Includes empty and 100-byte UTF-8, 65 overlength errors, 63 collisions,
63 invalid copy IDs, 64 occupied exits, one threshold stop and 16 new
operand mutations. Three older replays passed before refreshing the
live digest. 15 tests passed. Sorted unique input and successful allocation
assumed. Opaque IDs, unspecified padding zeroed. No compiled comparison,
masks, placement or gate. Existing addresses and tree writes deferred.
Next follow the shared vacant path into both tree insertion callees.
