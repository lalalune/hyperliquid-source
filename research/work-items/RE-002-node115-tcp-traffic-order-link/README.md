# TCP traffic order and endpoint serialization

RE-002 with RE-012. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and result

Can the two TCP report candidates with unequal lengths be reconciled with
the dispatch in the captured poll? A focused replay of the local Rust
reconstruction gives all 7,845 bytes of eight rust-core sort functions.
The 811-byte endpoint serializer is accounted for separately as application
code. Its implementing type belongs to net-utils. The earlier comparison
had selected a method from the generic serialization dependency.
The earlier 200-byte insertion and 881-byte tuple candidates remain in
the registry history along with the 273/276 wrapper and its rejected
drift placement. The 1,039-byte LZ4 collection candidate is still too
large for the 780-byte body at 0x477d970.

| Start | Operation | Raw object | After placement |
| --- | --- | ---: | ---: |
| 0x4768f00 | Insertion | 261 | 265/265 |
| 0x476c990 | Large sort wrapper | 245 | 276/276 |
| 0x4787550 | Drift sort | 1,962 | 2,014/2,014 |
| 0x476ccf0 | Stable quicksort | 2,291 | 2,358/2,358 |
| 0x47678b0 | Recursive pivot | 271 | 287/287 |
| 0x4769010 | Scratch sort | 1,151 | 1,191/1,191 |
| 0x4768060 | Four rows | 452 | 456/456 |
| 0x47689b0 | Eight rows | 982 | 998/998 |
| 0x4781f10 | Endpoint | 763 | 811/811 |

## Evidence and limits

The dispatch before the writer is visible at 0x4781deb and 0x4781dfa.
The latter goes through a relative pointer to the wrapper. The compiler
call graph connects the wrapper's previously unresolved field at +168
to the 2,014-byte drift body. The recursive quicksort reference uses
0x64eb180. The two quicksort source locations are 77:31 and 71:23.
The sign constant at 0x4559c0 has two 64-bit lanes. Negating the rate
before ranking yields the observed descending key, retaining negative
bit patterns and flipping the lower 63 bits for positive ones.

Calls at 0x477761f, 0x47777cc, 0x4776e3f and 0x47770c4 converge on
the serializer. It emits direction, IPv4 address and port, using the
In and Out literals and a two-digit table. The direct helper addresses
are hypotheses from the [reporter study](../RE-012-node115-tcp-reports/)
and the reserve calls, checked here against the full caller. The
[registry study](../RE-012-node115-registry-keys/) provides the ELF
and object reader. Callee identity outside these nine bodies, original
type names and build configuration remain open.

The [source delta](traffic.patch) isolates the rate order and the private
key serializer from the local transport reconstruction in a temporary
copy of net-utils. It keeps the original reporting tasks and existing
negative fixtures intact. The probe uses Rust 1.95.0, release ThinLTO,
checked overflow, 48 net-utils units, Tokio 1.53.1 and itoa 1.0.11.
No captured executable or reporting task ran. The [test](check.sh) uses
only the two Rust transformations with their key layout. It checks both
directions for every port and ordering around 20, 65 and 257 rows with
signed zeros, subnormals, infinities, NaNs and equal keys.

## Offline replay

Run from the checkout with the locked packages cached. The [comparison](compare.py)
takes each whole compiler section, resolves its own RELA fields from the
binding plan, and only then compares the result with the signed FDE.
There are no masks in the final comparison. Shifting each of 74 bindings
by eight bytes and flipping one bit at each of 8,656 byte positions
must individually fail. See [raw output](offline.log) and the
[per-function field records](linked-comparison.json).

```sh
p=research/work-items/RE-002-node115-tcp-traffic-order-link
for tag in a b; do
    d=work/tcp-traffic-order-$tag
    bash "$p/build.sh" "$d"
    python3 -B "$p/compare.py" "$d/target"
    bash "$p/check.sh" "$d"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Rust code in the compiler output retains its [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
The application reconstruction is MIT. No whole-node milestone changes.
