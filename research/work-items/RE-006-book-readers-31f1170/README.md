# RE-006 #3915 · Six Book readers and the RandomState key cache

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e2148750b6. Can two compiled bodies account for all six Book
windows in the RE-008-fam-a-order-decoders census, including the linked
TLS instructions?

## Evidence

ELF VAs and complete half-open FDEs. The two caller VAs above 0x559ac10 outside
the lane are only incoming references. Each any_inner has a call at
+0xef3 to its sequence reader. Only the first two of those sequence
readers have the same extent as the available object.

| Direct caller site | Book any_inner | Sequence target | Bytes |
|---|---|---|---:|
| 0x38a4696 | 0x31f1170..0x31f47de | 0x2fac6e0..0x2fad286 | 2982 |
| 0x38aa8e6 | 0x325b610..0x325ec7e | 0x2fad290..0x2fade36 | 2982 |
| 0x58ce0c6 | 0x49c4280..0x49c78ee | 0x4800900 | 2661 |
| 0x58ccca6 | 0x4ad3210..0x4ad687e | 0x47ffe40 | 2746 |

The RE-008 state/l/src/book.rs visitor models an eight-field Book.
The checks resolve the expected-length string, field names including
halfs, oid_to_key, cloid_tracker, bod, asset, user_states, last_trade_px
and total_sz, missing and duplicate field records, three jump tables
per any_inner (225, 18 and 10 signed entries), the Expected vtable
and the 32-byte empty map record including its second half. Source
locations use the target vendor root, recorded relative path, original
line and column, and adjusted path length. This applies to rmp-serde,
serde_core and hashbrown-0.15.2, only in the data checks.

### TLS

The 2982-byte functions have a GOTTPOFF operand at +0x2d3 naming
RandomState::new::KEYS. A separate exchange FDE 0x2fb0190 loads -0x450
into RBX at +0x12f, tests FS:[RBX+16] at +0x136 and increments FS:[RBX]
at +0x178. Its +0x593 call and both Book +0x9e2 calls reach 0x3f11000,
which sets the flag at +16. The sequence readers use R13. The replay
takes the signed offset from that witness, checks PT_TLS bounds and
encodes the register-preserving initial-exec to local-exec relaxation.
It validates the rewrite with byte_progress.relaxation_bytes and rejects
each changed opcode byte on both sides. The offset is target-assisted.
The indirect function pointers reached at any_inner +0x163b resolve to
60-byte accessors 0x3000c80 and 0x484e0a0. Each has a MOV and ADD
relaxation and a call to 0x3f11000 or 0x4e39080. The two resulting
accessor comparisons are confirmations only, outside the six windows.

## Reproduce

Linux x86-64, rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7, GNU
c++filt, locked dependencies cached. From the repository root with
two fresh work directories. The state harness alone failed to link
unix_millis for BolePool. The first adapter using std::time left
unresolved SystemTime symbols. clock.rs supplies the epoch clock via
Linux clock_gettime for linkage only. The allocator archive comes from
the existing serialize census. Neither the adapter, the allocator nor
the BolePool model receives credit. The replay selects only objects
belonging to a successfully linked build. No binary is executed.

```bash
set -eu
p=research/work-items/RE-006-book-readers-31f1170
q=research/work-items/RE-008-fam-a-order-decoders
s=research/work-items/RE-001-node115-first-party-serialize-census/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  d="$PWD/work/book-$i"
  CARGO_TARGET_DIR="$d/allocator" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    -j 5 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  rustc +1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 --emit=obj -o "$d/clock.o" "$p/clock.rs"
  CARGO_TARGET_DIR="$d" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc \
    --manifest-path "$q/state/b/Cargo.toml" --release --locked --offline -j 5 \
    --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/book.py" work/book-a work/book-b >work/book.log
cmp "$p/offline.log" work/book.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Append --generate to the book.py invocation to regenerate windows.json
and bodies.bin. For registration use --register instead, followed by
make catalogue. The repository replace_windows API retains the same
six IDs in fam-a-order-decoders.json with their prior candidates.

## Results and limitations

All sixteen post-ThinLTO CGU pairs agree byte for byte. Each function
must reproduce the RE-008 object hash, demangled name and entire RELA
list. The object has 57,744 equal bytes across 61,700 target bytes.
The initial differences are confined to 1,024 four-byte relocation
fields and the six TLS opcode bytes. layout.txt lists function length,
first operand offset and one symbol address per copy in the table
order. Repeated uses share that address. PC-relative fields use
S + A - P. After placement the comparison has no masks and 61,700
equal bytes. Each CIE, FDE and LSDA matches with zero padding change.
The replay rejects short and long windows, each single-byte flip,
each shifted operand, changed dispatch cells and damaged unwind data.

These are six physical copies of two bodies. The PerpMarket symbol is
representative and does not distinguish market roles. Names and nested
types in RE-008 include stand-ins. Callee differences are preserved in
offline.log. In addition to the two shorter sequence readers, the
254-byte cleanup candidate reaches 417-byte endpoints 0x4852d60 and
0x4857540. Error drops 0x30273d0, 0x3010040 and 0x3014620 differ
outside their own relocations. The sequence callee diagnostics show
the TLS opcodes before the separate placement check. No callee,
transitive dependency, full link layout, runtime behavior or component
identity claim is made. No gate requested. Next resolve the two shorter
sequence readers and distinguish the market-specific element paths.
