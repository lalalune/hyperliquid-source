# RE-008 · #3926 · Shortening of logged JSON (0x4ec7b10, 0x543d7a0, 0x5961e40)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what happens to a consensus message between its JSON value and the log line? The string helper
  [0x4ec7ff0](../RE-008-node115-consensus-liner-abbreviation-bytes/README.md) was known, its recursive caller was not.
- Claim status: observation for bytes, destinations, source locations and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

Three #115 FDEs that call each other are equal outside relocation fields, and equal in full after S + A - P. Unwind records and
exception tables are equal too. All three come from one source and one build.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x4ec7b10, shortening of a value | 1,236 | 1,102 | 35 |
| 0x543d7a0, loop that rebuilds an object | 772 | 733 | 11 |
| 0x5961e40, array collected in place | 509 | 471 | 11 |

- The value is a `serde_json::Value` whose objects keep their order (`preserve_order`, IndexMap 2.7.1, hashbrown 0.15.2).
- **Strings and the names of object members** go through 0x4ec7ff0: `0x` strings of more than 20 bytes keep 6 bytes, `..` and
  4 bytes. Numbers, booleans and null are returned unchanged.
- **Arrays** are shortened in their own buffer. **Objects** are rebuilt row by row in a new map.
- **Two names that become equal are merged.** The later value replaces the earlier one at the earlier position, so a logged map
  keyed by address can lose rows if two addresses agree in their first 4 and last 4 hexadecimal digits.

The match also fixes these points:

- The object is a plain `collect()`. `Map::with_capacity` followed by `extend` gives 1,350 bytes.
- Both functions are private to their crate: they are called directly, not through the GOT.
- hashbrown is built with `allocator-api2`, which adds the test for an empty allocation before the old table is freed.

## Limits

- Only the three functions are compared. Callees are bound by address; 0x4ec7ff0 is repeated as source because it is called.
- `line` and `room` in [liner.rs](source/node/liner.rs) are stand-ins, and [other.rs](source/node/other.rs) is scaffolding. They
  reproduce how #115 splits these functions into codegen units (3 units here) and are not evidence about the original crate.
  `room` stands for some second user of the table constructor 0x4efeeb0, without which it is inlined.
- 0x5951ca0 and 0x56329b0 are two copies of the same destructor in #115. The verifier tells them apart by their caller.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about 30 seconds.

```bash
P=research/work-items/RE-008-node115-c3926-json-shortening
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte of all three functions, changed
operands, and four source edits that must not match. [Comparison](records.json), [unlinked bodies](rebuilt.hex).
