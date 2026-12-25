# RE-009 #3910 legacy Zstandard read compatibility

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The prior RE-009-i3910-legacy44 graph establishes the one-shot path through
`0x628db01` for tags 7 and 64. The current writer produced modern frames
in those checks. No claim that a deployed table contains legacy frames.

The independently written safe Rust decoder handles v01–v07 within the
existing concatenation loop. Each magic starts fresh frame history. Only
v05–v07 use dictionaries. The shared entropy code now accepts larger legacy
table bounds through const generics, preserving modern defaults. Version 7
repeat Huffman needs an X4 predecessor, using integer thresholds from the
legacy44 selector at 0x62e24fa. The older generations differ in offset
updates, literal headers, sequence extensions and end markers. A zero-size
raw block ends v01–v06. In v07 it preserves the frame.

The licensed Zstandard 1.5.6 legacy sources used for the prior graph also
guided these protocol semantics. A Linux x86-64 native run used its same
offline build and unchanged legacy44 reference.cc with all original 314
inputs followed by 226 new synthetic inputs from more.py. The first 314
result lines compared identical to cases.txt. extra.txt retains the remaining
output rows in that format. Of 540 cases, 333 succeeded and 207 returned
errors. These include distinct FSE symbols and negative counts, seven
generations of FSE-coded Huffman weights, 12-bit trees, 129 sequences,
length extensions, dictionary reuse, undersized capacities and frame resets.
The initial diagnostic in logs/first-extra.log reports nine mismatches on an
earlier subset of 174 additions. Native v05–v07 continued self-contained
blocks after rejected dictionary initialization. The correction retains
the ID and offsets already read while withholding dictionary bytes and
uncommitted tables. The final two Rust tests compare every byte or error.

Reproduce from repository root with the integrated source. The patch
captures changes to existing files from e5492762d03394abe0da53b41bcb0d5a1c51d4f6.
The verifier reverses it in scratch and checks the exact original hashes.

```sh
p=research/work-items/RE-009-i3910-legacy45
q=research/work-items/RE-009-i3910-legacy44
python3 -B "$p/verify.py"
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --offline --locked -j1 --lib zstd::legacy
# Linux, with CRATE set to the cached zstd-sys-2.0.13+zstd.1.5.6.crate
w=$(mktemp -d)
bash research/work-items/RE-009-i3910-zstd43/build.sh "$CRATE" "$w/z156"
g++ -std=c++17 -O2 -I"$w/z156/zstd/lib" "$q/reference.cc" "$w/z156/libzstd.a" -pthread -o "$w/codec"
python3 -B "$q/fixtures.py" > "$w/inputs"
PYTHONPATH="$q" python3 -B "$p/more.py" >> "$w/inputs"
"$w/codec" < "$w/inputs" > "$w/results"
cat "$q/cases.txt" "$p/extra.txt" | cmp - "$w/results"
```

Only the isolated crate's two filtered tests ran locally. New native rows
exercise the public codec directly. The earlier RocksDB wrapper comparison
remains limited to the prior corpus. No captured execution, equivalence,
production table coverage, arbitrary malformed input parity, or completion
claim. Rust collapses codec failures to InvalidZstd and bounds appends by
the RocksDB destination capacity. It does not reproduce out-of-bounds reads.
