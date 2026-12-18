# RE-011 #3918 | Pretty JSON sealed header and block body

Component evm. Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a530fdfb43, RE-011-evm-archive-json-5af7b60. Can compiled Rust
account for the two field writers whose extents differed in that build?

## Evidence

ELF VAs, ends exclusive. The census checks the entire parent text
against its packet, decodes from 0x5af7b60 and verifies both call
destinations against its object symbols. Selected xrefs only.

| Model | Call | Complete FDE | Raw equal | Outside RELA |
|---|---|---|---|---|
| SealedHeader | 0x5af7d6b | 0x5b63d50..0x5b63f23 | 411/467 | 407/407 |
| BlockBody | 0x5af7de4 | 0x5b5f2d0..0x5b5f40c | 275/316 | 272/272 |

The first writes hash before header. At 0x5b63dc0 the address passed
to 0x4e2f650 is input+0x300. A nonzero return at 0x5b63dfd skips
header. At 0x5b63e58 it calls 0x5ae03e0 on the base. The second
passes input, input+0x18 and input+0x30 to three separate entry
writers at 0x5097b40, 0x5087400 and 0x507f2b0. The exact bytes
identify transactions, ommers and withdrawals in that order. After
the first two writes, nonzero return branches to 0x5b5f3cb and
a nonzero compound tag reaches 0x5b5f3b3. Both writers check the
indent before increment, and use end_object at 0x5b56530.

## Implementation and comparison

The parent build produced 677 and 552 bytes. This second build uses
the same MIT layout probe and lock from RE-011-node115-evm-reth115-json-22eb100,
the sealed writer, clone and prefixed hash model from
RE-011-evm-pretty-4212780 and the Vec-backed Buf writer from
RE-011-evm-pretty-transfer-5af7500. The latter reproduces the memory
increments after the opening braces at 0x5b63d8f and 0x5b5f30d.
Both writers now match outside 26 disjoint four-byte object PC32,
PLT32 or GOTPCREL fields with addend -4. Zero raw-identical, two
relocation-qualified and zero unmatched within these 783 bytes.
census.json retains raw target hex, differences, per-field destinations,
helper measurements and CFI. Neither FDE carries an LSDA.
The five field names, panic text and resolved serde_json Locations
are checked against the object. Renaming hash to Hash and ommers
to uncles preserved code bytes and failed the key checks.
All unmasked single-byte flips, omitted fields, shifted starts
and short and long extents were rejected.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Release opt-level 3 with
overflow checks, ThinLTO and two final-crate codegen units. Locked
serde 1.0.229 and serde_json 1.0.154. From repo root with fresh outputs

```sh
E=research/work-items/RE-011-evm-archive-fields-5b63d50
W=work/iter71
mkdir -p "$W"
(cd "$E" && sha256sum -c MANIFEST.sha256)
for f in a b renamed; do bash "$E/build.sh" "$W/in$f" "$f"; done
for f in a b; do
    python3 -B "$E/census.py" "$W/in$f" "$W/inrenamed" > "$W/in$f.txt"
    cmp "$E/offline.log" "$W/in$f.txt"
done
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

To regenerate use --write on the census command and run
python3 -B "$E/register.py" followed by make catalogue.

## Limits

Three helper bodies agree outside their fields and eight differ
in length in this build. The two packets use separate codegen
contexts. No combined build, transitive equivalence, upstream
type identity, actual header computation, vtable or final ELF claim.
The modeled fields of the nested transactions and header remain
stand-ins. No captured execution, duplicate helper credit, closed
component denominator or gate request. Next reconstruct the full
header writer at 0x5ae03e0 and compare its individual keys.
