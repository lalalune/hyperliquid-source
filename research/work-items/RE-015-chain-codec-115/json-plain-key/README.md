# RE-015 #3909 • Plain JSON chain keys and delimiter errors

Global configuration, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base cae734500d4241bf47cbf27404a8949874138fa2.
Previously the Rust visitor could position an unknown name but had no
reader consuming a key. This adds read_plain_chain_key under
src/node115-chain-name-codec with cursor and error results.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7.
From the root run

```sh
q=research/work-items/RE-015-chain-codec-115/json-plain-key
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

check.sh gives exact Cargo and rustc flags. offline.log records source
and lock hashes, tests, two-build check, raw FDE bytes by linked ELF VA,
relocations, case counts, unvisited instructions and vector digest.
Only locally authored Rust runs on the synthetic corpus.

## Evidence

Key readers [0x1ded990,0x1dedb11) and [0x3f7be60,0x3f7bfe1) use
0x100002600 for tab, LF, CR and space. They increment the reader index
at +40 on the opening quote, clear scratch length and call via 0x64e08f8.
Its RELATIVE target 0x5c56b60 calls scanner 0x5c567c0. The unescaped
quote branch 0x5c56cdb increments the index and returns a borrowed slice.
EOF stores code 4. The control branch increments before storing code 16.
0x5c56600 positions these at the current index and returns string tag 2.

Calls 0x1deda3f and 0x3f7bf0f classify via 0x2690d70 and 0x46826b0.
Unknown names take the correction path from sibling json-reader-position
before looking for a colon. A valid key consumes whitespace and exactly
one colon. Output byte 0..3 accompanies the reader pointer at +8.
Errors return 4 and a pointer. The key readers supply code 3 on exhausted
input outside the string, 10 on leading right brace, 17 on other nonquote
and 6 on noncolon. Helpers 0x1d75420 and 0x3ef1a90 call 0x5c56920 at
min(index+1,length) without committing that lookahead. Thus after
`"Local"` followed by LF, space and question mark, cursor stays 9
while line and column are 2 and 2.

## Implementation and comparison

Independent MIT Rust projects the observed codes and positions into
typed results. A packet-local static walker follows decoded branches,
registers and scalar memory in each reader, ignoring stack saves and
restores. It checks the returned pointer role. It uses the existing
instruction interpreter for both visitors and models the string, position,
allocation and formatting calls by contract. See json-reader-position and
json-initial-location for the underlying field and diagnostic checks.
The probe compares cursor, projected tag, code, line and byte column.

## Results and limitations

4,818 comparisons per reader, 9,636/9,636 matched. Every leading byte
and every byte following five quoted spellings were tested along with
raw controls, EOF, whitespace runs and offset prefixes. Flips to each
of the five expected fields were rejected. Ten tests, formatting,
Clippy and optimized repeat build passed. Only the overflow trap setup
and call were unvisited in each outer reader. No claim of path exhaustiveness,
general string decoding, allocator or ABI equivalence, compiled byte matches,
normalization, registration or gate change. Backslash processing and
non-UTF-8 spellings are outside the API contract. Next trace the escape
helper 0x5c55f50 and scratch-backed success at 0x5c56ca1.
