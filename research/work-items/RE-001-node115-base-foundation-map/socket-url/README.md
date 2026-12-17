# RE-001 #3906 · foundation · API socket URL suffix

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested against main `23cf025d77598f903c99965ca65e4655f92997fa`.
Replay of `75f2c1d89fd81a1a177a00539fafcef703bd63c5`.

Does the explicit socket branch substitute a default port or escape an IPv6 scope?

## Static observations

[Selected instructions, RELA rows, FDE ranges and bytes](static.log) use ELF VAs.
The sampled .rodata offsets equal their VAs. The [source location](../../RE-001-node115-location-154b36a/README.md)
anchors the containing range to base/api_url.rs.

* At 0x154afb1 the unsigned subtraction of 2 leaves table index 5 on borrow.
  For input words 0 and 1 the signed entry at 0x466d10 + 20 therefore
  selects 0x154b2a3. The format record at 0x446bc2 encodes literal `://`,
  one argument and literal `/`. The callback at 0x1560930 dispatches
  tag 0 at payload +2 to 0x16884d0 and tag 1 at +4 to 0x1688810.
* These targets agree with the [socket display comparison](../../RE-002-node115-address-display-source/README.md).
  The IPv4 port at payload +4 and IPv6 port at +24 are unsigned words
  passed to 0x16882a0. Its digit-pair table and single-digit path include
  zero. Both address templates retain the colon and port argument.
* The IPv6 dword at payload +20 selects 0x44b9d0 when zero, 0x44e52d
  otherwise. The latter places one literal percent byte before the scope
  argument inside the brackets. On the path from 0x1688823, 0x16888a1
  saves that dword at rbp-0x18. At 0x16888c9..0x16888df its address
  and the callback from slot 0x64e0270 form the middle argument.
  The RELATIVE addend 0x1688a20 identifies the dword formatter. For 7,
  the unsigned branches at 0x1688a3f and 0x1688aa8 reach the digit load
  at 0x1688ae2 with index 2*7+1 into 0x46ea12, yielding ASCII 7.
  The other formatting path also selects 0x44e52d for nonzero scope.
  The existing [socket](../../RE-002-node115-std-vtable-link/linked-comparison.json)
  and [integer](../../RE-002-node115-sysroot-shared-bindings-link/linked-comparison.json)
  comparisons cover these display helpers.
* Calls at 0x2ae8057 and 0x2cb3857 select words 6, 4, 3 or 2 and use
  the separate `http` template at 0x44e4a6. Both load a byte at +0x6f8
  and shift it left four bits. The 64-bit shift masks to six bits, so
  every input aliases one of four shift counts (0, 16, 32, 48).
  A scan of .text for E8/E9 rel32 to the builder found only these two
  calls. Neither establishes use of tags 0 or 1. Indirect calls and
  inlined copies remain unresolved.

## Interpretation and checks

`src/node115-base/src/api_url.rs` models this branch with Rust SocketAddr
display. It returns only the suffix. No changes to existing fixed routes.
[Before](before.log) the new test alone failed to compile (E0432, exit 101).
[Corrupt expectations](control.log) replacing port 0 with 3001 and escaping
the scope failed 2/2 (exit 101). [After restoration](after.log) both tests
and one existing URL regression passed. The full crate passed 189 tests.
Logs retain the relevant Cargo output,
omitting dependency warnings and build paths. Stable 1.97.1 was available
locally in place of the repository's 1.95.0. No dependency changes.

From repository root after `make index fde-index`, use Bash and Python 3.
The first test command applies to the base with only the new test added.
Run the control in a disposable checkout with the implementation applied.

```bash
set -eu
t=src/node115-base/tests/api_url_socket.rs
s=src/node115-base/src/api_url.rs
mkdir -p work/api-url
export CARGO_TARGET_DIR="$PWD/work/api-url/target"
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test api_url_socket
```

```bash
cp "$t" work/api-url/original.rs
trap 'cp work/api-url/original.rs "$t"' EXIT
sed -i 's/192.0.2.7:0\//192.0.2.7:3001\//;s/%7\]/%257\]/' "$t"
status=0
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test api_url_socket >work/api-url/control 2>&1 || status=$?
test "$status" = 101
grep -q '0 passed; 2 failed' work/api-url/control
cp work/api-url/original.rs "$t"
trap - EXIT
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test api_url_socket >work/api-url/after 2>&1
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test integration api_url_and_build_mode_match_node115_literals >work/api-url/existing 2>&1
rustfmt +stable --edition 2024 --check "$s" "$t"
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml >work/api-url/all 2>&1
awk '/^test result:/{n+=$4;f+=$6;i+=$8} END{print "crate totals",n,"passed",f,"failed",i,"ignored"}' work/api-url/all
python3 -B research/work-items/RE-001-node115-foundation-closure/verify.py --self-test
```

Static extraction (selected lines only, symbol annotations stripped, no byte masks):

```bash
b=artifacts/node/115/hl-node
sha256sum "$b" src/node115-base/{Cargo.lock,src/api_url.rs,tests/api_url_socket.rs}
objdump --version | head -1
readelf -SW "$b" | grep -E ' \.text | \.rodata '
cargo +stable -V
rustc +stable -V
grep -E '^0x(154afa0|1560930|16884d0|1688810|16882a0|1688a20|2ae7fd0|2cb37d0)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '^0+(64df6e8|64e11c[08]|64e1370|64e0270) '
for a in 154afa0 1560930 16884d0 1688810 16882a0 1688a20 2ae7fd0 2cb37d0; do
  end=$(awk -v a=0x$a '$1==a{print $2}' work/index/node-115-fde.tsv)
  objdump -d -Mintel -w --start-address=0x$a --stop-address=$end "$b"
done | grep -E '^ (154af[b-c]|154afd1|154b2[a-c]|15609[34]|16885(62|72|85|97)|16888(1f|23|30|33|35|65|8a|96|99|9b|a1|a8|bb|c9|cd|d4|db|df|e7|f9)|1688a(29|30|37|39|3f|a5|a8|d7|d9|db|dd|df|e2|e7)|16889(89|9c|b5|c7)|16882(a8|ab|c1|e1)|16883(0e|12|41|44|48|4b|4e|51|5d)|2(ae80|cb38)(0d|15|30|3a|3c|3f|4c|54|57|73|90))' | cut -d '<' -f1 | sed 's/ *$//'
python3 - <<'PY'
import re, struct
b=open('artifacts/node/115/hl-node','rb').read()
# .text file offset, size and VA delta from readelf -SW
for m in re.compile(b'[\xe8\xe9]').finditer(b,0x1418300,0x1418300+0x4fd7700-4):
    i=m.start()
    if i+0x1000+5+struct.unpack_from('<i',b,i+1)[0]==0x154afa0:
        print(hex(i+0x1000),b[i:i+5].hex())
for a,n in [(0x466d10,24),(0x446bc2,8),(0x434571,5),(0x44b9d0,8),
            (0x44e52d,11),(0x44e4a6,7),(0x46ea12,20)]:
    print(hex(a),b[a:a+n].hex(),repr(b[a:a+n]))
print([hex(0x466d10+i) for i in struct.unpack_from('<6i',b,0x466d10)])
PY
```

Static branch reconstruction only. No captured execution, exhaustive helper
comparison, ABI or byte identity claim, or gate change. Next trace whether
a producer constructs tags 0 or 1 for this builder.
