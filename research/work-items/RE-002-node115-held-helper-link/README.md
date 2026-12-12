# RE-002 · Rust thread-local key and error helpers

The four dependency bodies from [the held-lock lookup comparison](../RE-001-node115-held-identity/README.md)
match 198 of 198 bytes after placing their source relocations. This comparison uses the
Linux x86-64 node #115 ELF with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original packet at commit `067512a46b9672712b0370cb5cbd1d2461ade5ac` retains
the source objects and the unsuccessful extent comparisons. The later [ThinLTO comparison](../RE-001-node115-held-lifecycle/README.md)
identifies the key-taking lookup as a LocalKey specialization and reproduces the
three previously unequal extents. Only the enabled probe remains first-party.

| Rust 1.95.0 function | FDE start | Unplaced equal bytes | Placed equal bytes |
| --- | --- | ---: | ---: |
| LocalKey callback | 0x154d330 | 70 | 83 |
| Borrow panic | 0x1680ba0 | 35 | 47 |
| Thread-local access panic | 0x5c9d1c0 | 37 | 47 |
| BorrowError Display | 0x168a550 | 13 | 21 |

## Bindings and controls

The [replay](rebuild.py) reads the standalone callback object and the published core
and std object members. It applies the ELF addends and field addresses for PC32 and
GOTPCREL. The callback's initial-exec load into RBX becomes an immediate move of
the thread-pointer offset, derived from the first 40 bytes and size of PT_TLS.
No target instruction bytes are copied into the [linked functions](linked-code.bin).

* A [different registration caller](../RE-001-thread-local-dtor-registration-115/callers.tsv)
  at 0x156f404 also uses the initial TLS object, its state byte at +32 and the
  same destructor family. The caller supplies both the destructor address and
  the registrar GOT slot independently of the two lookup routines and callback.
* Three [ordinary DB-root formatting sites](../../../tools/re015_db_root_open_115.py)
  agree on the shared two-byte, one-argument template. The other two complete
  source literals each occur once in .rodata.
* A single 25-byte FDE tail-calls a formatter with the literal AccessError.
  Its GOT slot is unique. The [Rust sysroot census](../RE-002-node115-std-census/README.md)
  supplies Formatter::pad and panic_fmt destinations. The BorrowError Display
  address is the fourth measured entry. Their slots come from .rela.dyn.

All eleven individual eight-byte address shifts changed the placed functions,
one unequal byte per control. The [comparison](linked-comparison.json) retains
the source identities, bindings, code digests and controls. The original eager
destructor, registrar and AccessError Debug object lengths still differ from
the ELF. Their identities as call targets give no code credit for those functions.

## Offline replay

Run from the repository root on Linux x86-64 with Rust 1.95.0, its published
sysroot, the locked Cargo cache, GNU ar, Python and Capstone 5.0.7. The
[Rust notice](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT) apply to Rust code.

```sh
p=research/work-items/RE-002-node115-held-helper-link
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The original integrated Cargo comparison produced different 16-digit symbol
hashes in three checkout locations. The replay checks the two symbol names and
their hash syntax, then excludes only those suffixes from the parent JSON
comparison. It requires every original machine byte, relocation and unwind
record to agree. There are zero masks on the new linked code. Three clean
builds produced these SHA-256 digests.

```text
b58616990819b57b5f405c1432e349eceaa6b19302129f9c48e690fea424d8c1 linked-code.bin
df928bda9426eec9055a08ae8f30efe43fd6fab58f79ff388a1a9de0f194cb89 linked-comparison.json
```
