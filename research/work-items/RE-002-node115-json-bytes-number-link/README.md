# RE-002 · Number serialization into BytesMut and unsigned itoa writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 5 Number candidate](../RE-002-node115-json-value-writers-link/)
had a 599-byte function and a bytes 1.12.1 source Location at
1268:9. The node's callee has 522 bytes. Test the earlier
[itoa 1.0.11 hypothesis](../RE-002-node115-json-number-itoa-link/)
with bytes 1.11.1, serde_json 1.0.154 and Rust 1.95.0. The
[small probe](probe.rs) exercises writer specializations for compact
and pretty Values and several integer inputs. Its [manifest](probe.toml)
and [lock](probe.lock) describe a test build only. Upstream licenses
remain in effect.

## Findings

| Compiler role | FDEs | Code bytes |
| --- | ---: | ---: |
| Unsigned u32 write | 5 | 1,605 |
| Unsigned u64 write | 11 | 3,542 |
| Number::serialize | 1 | 522 |
| Total | 17 | 5,669 |

The new Number candidate at `0x2454f10` calls the signed and unsigned
itoa writers directly. Its bytes Location now agrees at line 1178,
column 9, in the remaining_mut subtraction. The paths still differ.
The compiler's path is 93 bytes in this build, the node's is 60.
Both Number compiler aliases have identical bytes and references.
The unsigned u64 function occurs in two compilation units with the
same bytes and equivalent operand roles. Retain both in the
[comparison](linked-comparison.json). No unique original package
graph or crate identity follows from these results.

## Placement

Exclude all 17 [measurements](windows.json) when reading witnesses.
For the unsigned writers the 321- and 322-byte FDEs are candidates
from the compiler search. Their placement uses only disjoint code,
compiler constants, source Locations and prior helper evidence.

* Find all 34 complete copies of the compiler's 200-byte decimal
  table in .rodata. Find all 38 matching vendored itoa Locations in
  .data.rel.ro from the path and compiler coordinates 215:1 and 224:1.
* Three independent signed writers and an unsigned writer at
  `0x46ef580` agree on both panic slots. Reproduce each of these
  four uncredited FDEs from the compiler and use its data for the
  adjacent integer group. The u32 Location is one record away from
  the u64 Location.
* For the other groups, decode nine neighboring functions from
  their FDE starts. Each contains a pair of RIP-relative LEAs whose
  references independently select the nearest decimal table and
  nearest u64 Location within 512 bytes. Eight pairs are adjacent.
  Select the closest such function within 64 KiB of each candidate.
  Preserve the exact instruction offsets and both addresses. This
  proximity rule is specific to these observed linker groups.
* Decode the separate Value serializer at `0x25bf910` afresh. Its
  jump selects Number. Its data references give the null literal,
  write failure descriptor and bytes Location. Verify the descriptor
  contents and the [put_slice](../RE-002-node115-bytes-block-link/),
  [Error::io](../RE-002-node115-serde-json-helper-link/) and
  [zmij](../RE-002-node115-zmij-source-link/) code against earlier
  compiler matches. Use the nearest signed and unsigned integer
  pair within 128 KiB for Number's calls.

## Checks

The compiler inputs match 5,179 bytes. With 84 PC32, 40 GOTPCREL
and two PLT32 operands placed, all **5,669 of 5,669 bytes** agree
without masks. CIEs and unwind programs agree separately. None
has an LSDA. Each one-byte start shift fails. Corrupting one bit at
every compiler offset differs or invalidates an operand. Moving
each destination by eight bytes gives 129 differences in 126
trials. All 6,414 alternative bindings fail with 22,469 differences.

## Offline replay

Use Rust 1.95.0, Python 3.14 and Capstone 5.0.7 with an offline
Cargo cache for the packages in probe.lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-bytes-number-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) covers separate build roots.
Neither probe nor node was executed. Other specializations, exact
source paths, dynamic libraries and whole-ELF identity remain open.
