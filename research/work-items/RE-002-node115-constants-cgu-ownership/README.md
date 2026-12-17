# RE-002 · Dependency ownership inside global_constants

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [original ThinLTO packet](../RE-015-node115-constants-thinlto-byte-matches/)
separated 22 inputs into five application methods and 17 library
specializations. The [Wave 4 consolidation](../RE-001-node115-first-party-wave4-consolidation/)
kept the owning compilation unit but counted all 22 as first-party.
The [replay](rebuild.py) requires agreement on the defining crate across
all object sections matching both the original code and relocation layout.
It checks the original FDE, both body hashes and the specific consolidated
source slice. Some unlinked code occurs more than once, so a byte search
alone cannot establish the owner. All 22 single-byte mutations fail.

| Defining crate | Functions | Bytes | Classification |
| --- | ---: | ---: | --- |
| global_constants | 5 | 5,231 | First party |
| serde_json | 11 | 8,146 | Vendored |
| serde_core | 1 | 139 | Vendored |
| core | 5 | 838 | Rust drop glue |

[Section and symbol evidence](ownership.json) records the original names,
IDs and object alternatives. Attribution follows the public implementation,
including drop glue specialized for a local Result type. The generated
AwsName deserializer remains under global_constants. All IDs and component
associations stay fixed. The older descriptive label at 0x17771b0 says
deserialize_ignored_any. Its source symbol is deserialize_struct. Both
identify a serde_json trait implementation. This result establishes the
source of the compiled candidate, without asserting an original symbol
name in the stripped executable.

[Seven error and visitor methods](../RE-002-node115-constants-json-errors-link/)
and [three numeric methods](../RE-002-node115-constants-json-numbers-link/)
now agree in all 4,432 bytes. This adds 287 equal positions over their
4,145 original matches. Their 80 references include calls to application
code. Six library functions remain partial. The previously matched 206-byte
I/O cleanup at 0x1778770 keeps its source and prior evidence. Reclassification
adds no bytes or functions to total coverage.

## Offline reproduction

The original unlocked resolution failed because the local Cargo index marked
serde 1.0.229 yanked. Seeding that build with the [third Serde census lock](../RE-002-node115-serde-monomorph-wave3-census/harness_main/Cargo.lock)
let Cargo retain the requested version. The resulting locked probe is
recorded beside the error methods. The original verifier accepted all
14,354 source bytes and four negative controls. Two new locked builds
reproduced the same ownership evidence. None executes the node or the
probe. See [offline results](offline.log).

```bash
set -e
p=research/work-items/RE-002-node115-constants-cgu-ownership
q=research/work-items/RE-002-node115-constants-json-errors-link
tmp=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$q/compile.py" --build-dir "$tmp/test"
python3 -B "$p/rebuild.py" --objects "$tmp/test/target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
