# RE-015 #3909 • Unicode escapes in JSON chain selection

Global configuration (constants), Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base a9b8bf778d7728ff2b9dae6e297682a410db9993.

## Reproduce

From the project root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 on Linux x86-64 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-unicode-escapes
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

check.sh gives the offline Cargo and optimized rustc commands. It
reuses the sibling json-byte-escapes probe and static reader model.
offline.log records source and lock hashes, repeated build digest,
FDE disassembly, raw data, relocations, case counts and vector digest.
Only independently authored Rust runs on synthetic inputs.

## Observations

0x5c56baa supplies strict mode 1. Selector 117 in the table at
0x946230 reaches 0x5c56105 and tail-jumps into [0x5c56110,0x5c565f6).
Calls 0x5c56130 and 0x5c56229 share [0x5c571d0,0x5c572a5).
It commits four bytes before combining signed table values through
slots 0x64ec4f8 and 0x64ec500 (0x9466d0 and 0x9464d0). A negative
result selects code 12. Short inputs advance to end and select 4.

An initial low surrogate or a second unit outside DC00..DFFF
takes code 20 at 0x5c564c0. A high surrogate requires backslash
and lowercase u. A wrong marker consumes the offending byte and
selects 23 at 0x5c56508. Missing bytes use 4. The valid pair path
combines two ten-bit quantities, adds 65536 and packs four bytes
using the masks at 0x456210 and 0x450670.

## Comparison and limits

Previously read_chain_key stopped at the Unicode selector. Independent
MIT Rust in src/node115-chain-name-codec now uses checked scalar
conversion and char::encode_utf8. The static oracle reconstructs table
lookups and packed output directly from the observed operations.
It uses the visitor length rejection at 0x2690d73..0x2690d7d and
interprets 0x2690d70 for lengths 5 and 7. Results compare cursor,
tag, diagnostic spelling, code, line and column.

At each of two offsets the corpus covers all 65,536 first units,
all 1,048,576 valid pairs, all 412 nonempty subsets of escaped letters
in the four names, every byte in every digit position of both units,
short reads and malformed pair markers. All 2,233,174 matched. Six field mutations were rejected.
This is a semantic comparison for strict mode. No allocator, whole
function byte match, normalization, ABI or global gate claim. No window
registration requested. Next identify the upstream UTF-8 guarantee or
validation branch for raw bytes entering these key readers.
