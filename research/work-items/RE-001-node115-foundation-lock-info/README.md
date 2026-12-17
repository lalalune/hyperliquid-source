# RE-001 | Info-server lock captures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local changes.
Static comparison and synthetic Rust tests only.

## Buffers at 0x29d2110

The direct caller at `0x2979a44` puts the capture at RSP+32. Four
16-byte copies fill its first 64 bytes and the caller writes pointers
at +64 and +72. It clears EDX and supplies the location
`info_server/src/abci_state_info_handler.rs` line 82 column 16.
Both transfers reach `0x2a41780`.

During cleanup at `0x29d2aa4` the wrapper loads a capacity at +24.
RBP starts at 0x7fffffffffffffff. Adding three gives a signed lower
bound of i64::MIN + 2. The first two signed values skip the free,
as does zero. The other branch passes the pointer at +32 to the sized
deallocator. Cleanup then checks the first capacity at +0 and frees
the pointer at +8 only for a nonzero capacity. The [probe](driver.rs)
uses a nested optional String followed in drop order by a String.
The layout test checks both offsets and the 80-byte total.

## Vector at 0x29d5ae0

The caller at `0x2969610` copies three words, adds two pointers,
clears EDX and supplies line 604 column 47 of the same file. Both
operation transfers reach `0x2a5c2e0`. At `0x29d6431` the scope passes
the capture pointer to `0x23297e0` for element destruction. The normal
and secondary unwind tails both multiply the capacity by 120 before
freeing the allocation.

The [build](build.sh) uses a 120-byte synthetic row and an LLVM inlining
threshold of 170 on the driver. It reproduces the call boundary. The row
destructor loop remains 132 versus 308 bytes. In the target it frees
a byte buffer at +32, tests a tag at +0 and visits tree data at +8
for tags at least two. Exact row fields, application calls and element
destruction remain open. The threshold and the nested buffer types are
reconstruction choices.

## Checks

[Two builds](validation.txt) agree on [bytes](rebuilt.hex) and
[records](records.json) for both scopes. Of 4,987 bytes, 4,320 agree
raw and all 4,303 outside checked relocation and TLS fields agree.
The [verifier](verify.py) binds caller sites, both application transfers,
release, worker and diagnostic dependencies. It checks the sentinel
adjustment, pointer offset and both strides with mutations, along with
entry bytes and 159 displacement changes. The 693-byte collector in this
build differs from the 525-byte target. The [separate rebuild](../RE-001-node115-foundation-lock-acquire/README.md)
of that collector is rechecked. Sixteen matching support bodies are
excluded from new credit. Synthetic tests exercise missing, nested
missing, empty and nonempty buffers, a populated vector, worker-query
panic and recursive release.

123 of 140 large scopes now have relocation-qualified comparisons.
The remaining 17 and full Foundation identity are open. New work is MIT.
Upstream sources retain their own licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-lock-info
for i in a b; do
    w=work/lock-info-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "${p%-info}-snapshot/test.sh" "$w/out" "$w/rate/release/deps"
done
```
