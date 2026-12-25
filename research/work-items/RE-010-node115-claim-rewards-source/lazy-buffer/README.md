# RE-010 #3924 claimRewards first buffer access

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 903e3f8a0c181bd5b4d67286b99bbfc7b43b7aeb the prepared backend held an optional buffer but had no
first-access transition. Independent MIT Rust in
src/node115-claim-rewards/writer.rs adds LedgerBackend::buffer_mut.

## Reproduce

Run at project root on Linux x86-64 with rustc 1.95.0, crate Cargo.lock,
Python and Capstone as recorded in static.log. Only independent Rust runs.
The replay uses the sibling immediate-writer decoder and its caller checks.

~~~sh
set -eo pipefail
c=src/node115-claim-rewards
d=research/work-items/RE-010-node115-claim-rewards-source
for mode in '' --release; do cargo test --locked --offline --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare lazy-buffer; do
  python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $d/lazy-buffer/MANIFEST.sha256
~~~

## Evidence

static.log includes raw ELF VA instructions and FDE hashes. The post path
at 0x4e3c716 passes the return from 0x14c3950 directly to 0x1533e80.
In [0x14c3950,0x14c3ab2), subtracting capacity from zero overflows only
for 0x8000000000000000. All other capacities return backend+24 unchanged.
The absent case copies the name (empty uses dangling address 1), prepares
14 initialized option bytes and calls 0x15b6b70. The options are passed
as bytes without assigning names to the individual switches. Result tag
1 takes the divergent path through [0x14c3ac0,0x14c3b27), whose format
data at 0x4304a5 separates two values with a colon and space. The name
and error interpretation is inferred from the arguments. Successful
access allocates 16384 bytes and calls 0x14c48d0 before publishing the
capacity, pointer, zero length, clear flag and returned 32-bit handle.
The Rust tuple projects those fields and leaves handle ownership generic.

## Results and limitations

tests.log records offline tests with checkout paths stripped. Each Rust
build matched 1024 static predictions over four names, two presence states,
two open outcomes and 64 handles. Flipping option byte 10, halving capacity
and reversing the result branch broke 512, 256 and 512 cases respectively.
The retry test checks that a caught failure leaves the buffer absent.
The probe checks projected state and opener arguments. It does not compare
allocation failure, cleanup, panic payload, physical layout, filesystem
effects or compiled identity. No masks, registration or gate proposed.
Next follow the returned buffer into 0x1533e80 and resolve error disposal.
