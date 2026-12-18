# RE-002 #3929 · REVM BLOCKHASH caller

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Caller bytes

The complete FDE at `0x43319a0` agrees with an unlinked
revm-interpreter 41.0.0 [compiler section](bodies.bin) on 350 of
354 bytes. The four displacement bytes at offset 266 differ. This
one R_X86_64_GOTPCREL field has addend −4 and remains zero in the
compiler object. No target address enters the build. The FDE remains
unplaced and contributes no complete byte-exact match.

The [comparison](compare.py) uses the
[control reader](../RE-002-node115-tokio-revm-control-raw/compare.py)
to recover five 256-entry tables with 64 distinct complete PUSH, DUP
and SWAP functions. Each agrees on four source positions and the
three ORIGIN, GASPRICE and CHAINID bodies. Opcode 0x40 uniquely selects
this handler in both `0x6485ef8` and `0x6486c60`.

## Host and provider limits

[table.rs](table.rs) uses the REVM context, instruction table and
`WrapDatabaseRef<&Provider>`. The [build](build.py) selects
optional_balance_check, optional_block_gas_limit and optional_no_base_fee
in revm-context 41.0.0. The compiler reports host journal offset
`0x270` and journal database offset `0x128`. The handler reads a
reference at `0x398`, the sum of these offsets. The probe supplies
neither padding nor manually assigned field offsets.

[provider.rs](provider.rs) is an independently written stand-in. It
queries a BTreeMap of block hashes and falls back to EmptyDB. The
compiler's `DatabaseRef::block_hash_ref` body is 588 bytes. The target
call uses slot `0x64e6450` reaching `0x43c8b20`, a 920-byte body.
The [observations](records.json) preserve that mismatch. The provider,
call displacement and slot receive no credit. This test cannot establish
the private database implementation or exact host and feature choices.

## Negative controls

| Native handler | One table codegen unit | 16 table codegen units |
| --- | --- | --- |
| `0x43319a0` | 350/354 raw, 0 literal differences | 333/354 raw, 17 literal differences |
| `0x29951e0` | 339/354 raw, 11 literal differences | 344/354 raw, 6 literal differences |
| `0x4f04fc0` | 339/354 raw, 11 literal differences | 344/354 raw, 6 literal differences |

The latter two use the same native slot, but differ from the first
in the order of the two instructions preparing the call. The 16-unit
object has that order and instead differs from these two at six register
selection bytes. The other handler at `0x2995350` has 869 bytes.
All three remain outside this packet's coverage. The existing
`node115-i3929-hse-29951e0` record stays unchanged. The checker also
rejects 350 one-bit mutations, omission of the field, a one-byte shift
and 510 other table roles.

## Offline reproduction

Use rustc 1.95.0, cc, GNU ld and readelf, Python 3.12+, pyelftools
0.33 and Capstone 5.0.7. Obtain the Wave 6 release/deps directory as
`d` and the registry archive directory as `c` from the
[host dispatch instructions](../RE-002-node115-tokio-revm-host-dispatch/README.md).

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-blockhash
b=$(mktemp -d "$PWD/work/revm-blockhash.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --deps "$d" --archive "$c/revm-context-41.0.0.crate" \
    --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [capture script](capture.py) preserves original ThinLTO objects
before the [driver](driver.rs) links. GNU ld with `-r` collects the
reference graph. The [offline run](offline.log) used separate clean roots
with the same Wave 6 libraries. The checker verifies the stable source
and comparison outputs by default. Add `--strict-local` to require the
same [local build hashes](local.json). No binary is run. Upstream
[REVM](REVM-LICENSE-MIT) and [Rust](RUST-LICENSE-MIT) licenses apply.
