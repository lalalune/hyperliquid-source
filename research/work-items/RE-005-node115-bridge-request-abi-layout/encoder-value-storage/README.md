# RE-005 #3917 bridge request encoder storage

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at a4ba11753119435f907ff14dba6ad43c40405585. Partial behavior.
Changed src/node115-bridge-request-abi/src/{lib,words}.rs.

## Reproduce

From repository root with assertions enabled and baseline Git object present.
Versions, hashes and opt 0/3 flags in logs and run.sh. Default linker.
Only rebuilt Rust runs natively. MIT parser and monitor adapted from
encoder-collector-return and encoder-layout-release.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/encoder-value-storage
bash $p/run.sh --baseline >work/old-values
cmp work/old-values $p/before.log
bash $p/run.sh >work/new-values
cmp work/new-values $p/offline.log
sha256sum -c $p/MANIFEST.sha256
for x in encoder-{token-normalization,leaf-words,nested-sequences,collector-return,layout-release}; do
  bash $d/$x/run.sh >work/breg$x
done
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
~~~

## Evidence

Change types: non-ui
Runtime logs: [Before](before.log), [after](offline.log), [regression](regression.txt).
Test results: repeated builds at both levels agree. 61/72 mismatches before,
0/72 after. Both release controls diverge.
Proof of change: case 1 allocated two extra 80-byte vectors in Value::descriptor.
The shared projection now consumes borrowed children directly. Its sequence
matches +32 +64 +64 +5120 -64 -64 -32 with five words returned.

ELF VAs. Through slot 0x64e0140, 0x169e350 calls 0x169c190 at
0x169e371. Nonempty input spans of 40-byte records produce a single
32-byte slot per record at 0x169c1e9. Conversion at 0x169c216 calls
0x169dcc0, which reenters the allocator loop at 0x169dd11 or 0x169ddac.
No intermediate child input copies observed. Full FDE bytes in logs.
Cases from encoder-nested-sequences include empty and nested groups and
producer-derived inputs. Hex encodes tag, little endian u16 length, then
payload or children. Signed byte sizes track allocations and releases in
order. Equals gives word count. Assert allocation phase precedes all frees.
Remove only flatten output allocation and consumed word storage release
using the collector trace because Rust returns the word vector. No address,
alignment or identity comparison. Mutating ownership at 0x169e4be or
release shift at 0x169c816 changes case 3. Relaxing the mask at 0x169c1e5
to f0 was insensitive on that aligned input.

No allocator internals, unwind, compiled identity, registry or gate claim.
Next compare recursive release after a child length failure.
