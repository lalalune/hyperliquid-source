# RE-011 #3922: hash-count error expectation data

Component evm-rpc; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`; final fetched main
`98827506961288d8db81c904c03a5038cb9adc07`. Static data observation and
independent MIT Rust comparison, with explicit helper identity limits.

## New result and overlap

The prior count-map, hash-value and hash-close-priority packets establish the
request ownership and collector/closing decisions. The scalar reader and length
error helper already occur in the Wave 7 and Wave 18 dependency censuses, with
later peer relocation comparisons. They are **not new functions here**.
The formatter bodies are already linked in json-serde-format-link and
json-expected-literals-link. This packet instead compares their complete
expectation data objects and connects them to this request's two error families.
Those earlier code comparisons leave full data layout open. No additional
function bytes, first-party implementation credit or gate changes are requested.
The evm-rpc catalogue and empty seed-candidates record were consulted; all-branch
#3922 history and newly fetched main's changed paths were checked for overlap.

## Observations

Addresses are original ELF VAs. observations.json records actual .eh_frame
FDE/CIE/LSDA identities and whole-body hashes for the collector, length helper,
byte reader and two formatter callees. Selected original instruction bytes are
retained, including the complete 158-byte length helper. Linear decoding is
complete for these extents; this is not full reachable-CFG/unwind closure.

The collector calls `0x2697220` at `0x26945eb` with the short length in r14.
Its extra-byte success arm sets edi=33 at `0x26945f2` and jumps to that same
call. The length helper retains the observed length in r14. Independently, it
passes constant 32 at `0x459340` to formatting, using the 18-byte format program
at `0x4307bb`: `08 | exactly[space] | c0 | 06 | [space]bytes | 00`.
The supplied length is therefore the invalid input length; 32 is the expected
width. The format program is compared against compiler-produced data, not decoded
by an invented format-bytecode interpreter.

After formatting, the helper passes the resulting string span and the table
at `0x64371c0` to `0x2cf1300`. Normal and unwind exits release that temporary
allocation only when its capacity is nonzero. Existing dependency comparisons
identify the callee as the invalid-length constructor; its internals are not
reimplemented here.

| Data object | Size | Header (drop, size, alignment) | +24 RELATIVE target |
| --- | ---: | --- | --- |
| 0x64371c0 | 32 | (0,16,8) | 0x5c4f180, string-reference Expected formatter |
| 0x641ffc0 | 32 | (0,0,1) | 0x26a1be0, u8 expectation |
| 0x6435470 | 32 | (0,0,1) | 0x26a1be0, same u8 expectation |

The byte reader references the second table at `0x1df1547` and `0x1df15e2`,
and the third at `0x1df15b2`. Thus the distinct data addresses do not imply
distinct expected scalar types. The formatter at `0x26a1be0` supplies exactly
`u8` from `0x94517e`, length 2. The string-reference formatter instead forwards
the span's pointer and length through the output writer's +24 method slot.
Every table has exactly one relocation within its 32-byte extent: type 8,
symbol index zero, at +24. File pointer bytes are zero; treating those zeros
as a null formatting method would lose the runtime relocation.

## Source-backed comparison and controls

Run from repo root with Python/Capstone/pyelftools and rustc 1.95.0:

```sh
python3 -B research/work-items/RE-011-i3922-evm-rpc-ownership-hash-error-data/replay.py
```

No arguments are needed; default replay never rewrites tracked files. It builds
two fresh Rust objects sequentially under ignored work/, verifies identical
objects, follows actual R_X86_64_64 source relocations from the two exported
trait references to their entire tables, and compares all 32 file bytes plus
the symbolic method edge with each target table. The declared method bindings
use the previously identified formatter callees above, not a search over target
bytes. Resolving those edges gives equality of all loaded table bytes. This is
a concrete candidate trait layout, not proof of a unique source type or a
stable cross-version Rust ABI.

The source HASH_WIDTH symbol has exactly eight bytes. The format program is
reached through the compiler's actual PC32 relocation in hash_expected, rather
than an arbitrary matching substring. The u8 literal is also present in the
fresh object. These objects total **124 physical data bytes**, or 92 after
collapsing the duplicate byte-expectation table. None were registered as new
code windows. There are no code/data normalization masks.

The fresh formatter functions do **not** match the target: string forwarding
is 19 versus 23 bytes, and the byte expectation is 21 versus 25 bytes. The fresh
build calls Formatter::write_str where the established target bodies inline
writer dispatch. This negative result is retained in observations.json; no
fresh formatter identity or transitive linked-helper closure is claimed.

111 negative controls reject each table byte mutation, three wrong formatter
bindings per table (zero, shifted and sibling), and truncated/extended tables.
The authored Rust executable checks 34 width expectations (0..33), rejects every
width other than 32 for the hash expectation, and checks string forwarding and
u8 expectation. Only that authored probe executes. These are data/formatting
checks, not captured-node or malformed-JSON differential execution.

Licensed source context: src/node-runtime/vendor/serde_core-1.0.229/src/de/mod.rs
contains Expected and its &str implementation (MIT/Apache-2.0, existing notices
preserved). No vendor source is copied into this independently authored probe.
It has no Cargo or external Rust dependencies.

## Verification and remaining gaps

make doctor verify and make reproduce passed; see validation.txt for exact
commands and tools. Full suite/catalogue remain coordinator-owned. Early scratch
queries had an absent harness path and a nonmatching rg query; an exploratory
instruction range began inside an instruction and failed decoding. The corrected
range uses 0x26945e8..0x26945f9. No failed observation is retained as evidence.

This closes expectation data and diagnostic ownership, not full hash request
admission. Numeric parser/cursor behavior, concrete JSON error text and position,
allocator and writer implementations, all call/relocation relationships,
exception behavior, integrated RPC execution and whole-ELF identity remain open.
A next distinct task is composition of the already identified numeric reader
with the collector's extra-probe/closing behavior on concrete offline inputs.
