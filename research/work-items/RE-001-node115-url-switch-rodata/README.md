# RE-001 #3929 · URL parser switch placements in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 52be661f01. Foundation allocation, vendored-crates dependency.
Can the eight switch inputs from the [url 2.5.4 link](../RE-002-node115-url-source-link/)
be reconstructed from the object files, with their exact case ordering?

## Evidence

ELF VAs, data VAs equal file offsets. Each row is one complete
relocatable input section, with a single RIP-relative LEA. The consumer
is a complete registered FDE. The [records](records.json) retain code
hashes, symbols, sizes and instruction bytes.

| URL function | Consumer | LEA | Data | Cells | Distinct destinations |
| --- | --- | --- | --- | ---: | ---: |
| default_port | 0x5d02610 | 0x5d02618 | 0x94ffe8 | 4 | 4 |
| parse_host | 0x5d03bd0 | 0x5d03bfe | 0x94fff8 | 85 | 7 |
| parse_path | 0x5d041f0 | 0x5d049bd | 0x95014c | 6 | 5 |
| after_double_slash | 0x5d07170 | 0x5d071e8 | 0x950164 | 30 | 3 |
| check_url_code_point | 0x5d080f0 | 0x5d08220 | 0x9501dc | 94 | 2 |
| SchemeType::from | 0x5d0a670 | 0x5d0a67a | 0x95037c | 4 | 4 |
| SchemeType::from | 0x5d0a6f0 | 0x5d0a702 | 0x95038c | 4 | 4 |
| Host::parse_opaque | 0x5d0bbc0 | 0x5d0bc47 | 0x95060c | 125 | 2 |

The first seven sections abut through 0x95039c exclusive. The two
SchemeType instances have different placed bytes. Each destination
in the second has a function-relative offset eight larger than its
counterpart in the first.

The unsigned guard at 0x5d08214 subtracts 33 and tests against 93.
Of those 94 slots, 19 punctuation bytes select 0x5d08230, and 75
select 0x5d08369. The alphanumeric tests at 0x5d081f7..0x5d08214
bypass the table for letters and digits. Percent also has its own
handling in url's parser.rs. A table slot alone cannot establish
that an input reaches the corresponding branch.

At 0x5d0bc65 a value at most 124 branches to the indexed read at
0x5d0bcf2. Exactly 17 slots lead to 0x5d0bcfb, which stores tag
5 at output offset 8. The others lead to the loop at 0x5d0bc51.
The first set agrees with the invalid character predicate in
url's host.rs for the opaque domain path. Bracketed IPv6 inputs
take a separate path. Both partitions are checked in full, including
the endpoints. Swapping the first pair preserves the set of local
destinations and fails both partition checks.

## Implementation and comparison

The [replay](url_tables.py) uses the [switch comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
and [source check](../RE-001-node115-reader-variant-rodata/variants.py).
Removing 170 previously placed four-byte operands at object relocation
offsets (types 2, 4, 9, 41 or 42) reproduces all eight unlinked code
hashes. A decoded LEA supplies each section VA. The PC32 calculation
uses the registered consumer VA plus local symbol offset plus addend
minus cell VA. All 352 signed words hit local instructions in Capstone
and GNU objdump. The resulting [1,408 bytes](linked.bin) in VA order
agree without masks and match the earlier link's per-table digests.
Four-byte shifts in either direction and single-bit changes at the
first, middle and last byte of each section fail equality.

## Reproduce

Run from repository root, Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12, pyelftools, Capstone 5 and GNU binutils 2.42. The existing
probe uses its locked dependencies offline with saved ThinLTO objects
and path remapping. Two fresh builds reproduced the link report, linked
code and [static comparison log](offline.log). Initial registration
adds `--discover --register` to the table replay then runs `make catalogue`.

```sh
p=research/work-items/RE-001-node115-url-switch-rodata
u=research/work-items/RE-002-node115-url-source-link
for out in work/url-a work/url-b; do
    export CARGO_TARGET_DIR="$PWD/$out/url" CARGO_BUILD_JOBS=5
    bash "$u/compile.sh"
    python3 -B "$u/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
    python3 -B "$p/url_tables.py" "$out" >"$out/check.log"
    cmp "$out/check.log" "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

No binary execution, independent final link, new code credit or gate
change. Literal and constant inputs, indirect calls, unwind and vtables
remain outside this comparison. Next isolate the unmerged literal inputs
following 0x95039c and confirm their own references.
