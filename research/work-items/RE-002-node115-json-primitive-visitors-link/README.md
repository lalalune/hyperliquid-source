# RE-002 · Primitive JSON visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover five serde_json 1.0.154 deserializer specializations. The two
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/) entries have
matching [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
counterparts. Preserve their source offsets and relocation geometry
in the [comparison](linked-comparison.json). The second probe supplies
all five compiler inputs. Use one canonical registry ID per interval.

| Visitor | Wave 20 A and B | Wave 20 B |
| --- | --- | --- |
| f64 | 0x1e24050 | 0x3fbc520, 0x525dce0 |
| u32 | 0x1e3e2b0 | 0x3fd2240 |

## Placement

Exclude all five intervals before finding references. Seventeen
separate witnesses receive no credit in this comparison.

* Each cluster has one 775-byte lookahead entry in the previous
  0x110000 bytes and an adjacent 389-byte number visitor. Check both
  complete compiler layouts with every relocation. Require agreement
  on peek_error, parse_integer, invalid_type and fix_position.
  Validate the [string parser](../RE-002-node115-serde-json-reserve-link/),
  [invalid type](../RE-002-node115-json-error-tables-link/) and
  [invalid value](../RE-002-node115-json-numeric-link/) slots by
  unique complete helper matches. The neighboring visitor also
  identifies read.rs at line 570 column 9 and its arithmetic panic.
  The public compiler object has line 597 column 9.
* Verify the rebuilt Expected tables and 25-byte formatters against
  the exact type strings in the serde_core object. Each local table
  is the sole one with its type within 512 bytes of the neighboring
  visitor's local table. For u32 the other table with the same
  formatter is distinguished by 105-byte invalid-type formatters
  referencing that table and the diagnostic text. Keep all candidates.
* Each of the two 16-byte constants in the f64 conversion occurs
  exactly once in .rodata.

## Checks

The compiler inputs agree on 1,680 of 1,884 bytes before placement.
After 23 PLT32, 20 PC32 and 9 GOTPCREL placements, all **1,884 bytes**
agree without masks. All five CIE and FDE comparisons pass. None
has an LSDA. Each one-byte start shift fails. A bit mutation at each
input byte fails comparison or invalidates an operand. Moving each
address by eight yields 54 differing bytes across 52 tests. All 711
alternative bindings fail with 2,368 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached crates
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-primitive-visitors-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two retained Wave 20 B
object directories. Neither probe nor node was executed. Exact
original crate revision, type identity beyond these witnesses,
remaining methods, linked data and whole-ELF equivalence stay open.

## Registration replay

At a681f8103 the Wave 20 verifier stopped with
`registered Wave-20 windows differ from the merge plan` because it
could not replay the eight JSON placements. The plan now verifies
the three report and archive pairs, checks the eight original compiler
hashes and replays the 2,894 bytes of lookahead and visitor methods.
The remaining lookahead and string methods fall outside Wave 20.
