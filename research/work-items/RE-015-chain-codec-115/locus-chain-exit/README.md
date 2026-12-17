# RE-015 #3909 • Chain reader failures through both Locus exits

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 6ed072b1252a7980c5a7c49a2f93152273ac5c19.

## Reproduce

At the packet revision from repository root with Linux x86-64, rustc
1.95.0, Python 3.12, Capstone 5 and binutils run

```sh
p=research/work-items/RE-015-chain-codec-115/locus-chain-exit
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records tool versions, source and lock hashes, two-build
checks, FDE identities and selected raw instructions at ELF VAs.
In [0x1f7e100,0x1f82681) the map call 0x1f7ef67 and sequence call
0x1f8107b both target 0x2674e40. In [0x4112920,0x4116e5e) calls
0x4113764 and 0x411587b target 0x467f590. The error byte comparison
against 1 routes the pointer at result+8 to tag 2 storage at stack
+0x1760 or +0x1610 (pointer one word later). The same base feeds
the 0xba0 copy preceding each closing scan. The replay follows direct
branches from the error arms to these four calls. Paths are structural
witnesses through cleanup, assuming returning calls. Branch feasibility
for arbitrary owned fields and destructor behavior remain unresolved.

## Implementation and comparison

Previously the chain reader and outer visitor returned separate states.
Independent MIT read_locus_chain in src/node115-chain-name-codec/src/locus.rs
now continues on success and runs finish_locus on failure. For example
an unknown positional name followed by comma, newline and space leaves
the next token unread while retaining the name's original line and
column. Depth exhausted at an inner brace becomes one on the outer
exit. Duplicate and short sequence messages receive consumed positions.

2,490 static comparisons matched across four sites. Fixtures start
at an already decoded map key or after five synthetic elements. They
combine the previous access and payload contracts, target visitor
interpreter, and closing constants decoded from each actual callee.
They cover all separator bytes, EOF, duplicates, named and object
forms, invalid types, malformed null, recursion and outer punctuation.
Five corrupted cursor, depth, outcome and position values were rejected.
30 tests, fmt, Clippy, duplicate optimized builds and the previous raw
visitor comparisons passed. No captured execution or new code placement,
masks or gate. Full message formatting, relocation closure and later
fields are excluded. Next trace map key iteration after successful chn
through an actual duplicate or missing-field end.
