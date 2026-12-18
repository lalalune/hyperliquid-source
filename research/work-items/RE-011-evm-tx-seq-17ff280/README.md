# RE-011 #3918 · Six EVM transaction byte-sequence readers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e673a5a506ed15b73ab08a5f2eaec047f54e2dd9`. Scope covers this packet,
the evm shard, evidence pins and generated catalogue output. No gate change.

## Evidence

The record names and arities come from the target's borrowed strings
`struct NAME with N elements`. Each call below is E8 inside a caller FDE.
All addresses are ELF VAs. Each complete FDE has an equal-length post-ThinLTO
STT_FUNC in each of two clean builds.

| Record | Fields | Call | Half-open extent | Raw equal | Relocations |
|---|---:|---|---|---:|---:|
| TxLegacyWire | 7 | 0x19dc8d3 | 0x17fdfb0..0x17fe3da | 1005/1066 | 16 |
| TxEip1559Wire | 9 | 0x1b81991 | 0x17fe840..0x17feda6 | 1280/1382 | 27 |
| TxEip2930Wire | 8 | 0x193a785 | 0x17fedb0..0x17ff273 | 1124/1219 | 25 |
| TxEip4844Wire | 11 | 0x1b12bca | 0x17ff280..0x17ffb04 | 2025/2180 | 41 |
| TxEip7702Wire | 10 | 0x1bf5753 | 0x17ffb10..0x1800322 | 1926/2066 | 37 |
| SignedAuthorizationWire | 6 | 0x1a80604 | 0x1809610..0x18099d6 | 899/966 | 17 |

These six disjoint extents cover the copied-byte sequence path used for
MessagePack bin input. For example, 0x1809624..0x1809646 reports length
zero on an absent or empty iterator. Exhaustion after the first byte reports
one at 0x1809697. The second byte reaches 0x2649540 at 0x18096b9. The
counter checks at 0x1809667 and 0x180969e guard the two increments and branch
to the overflow path at 0x18099c9. The 4844 reader calls 0x2340600 and
0x233edf0 after the access list. The 7702 reader instead calls 0x233ead0.
The source assigns these to blob hashes and blob fee, and to authorizations,
respectively. The field types are an inference from the compiled model.
A matching outer reader alone cannot establish which later fields are reachable.

## Implementation and comparison

`quantity.patch` adapts the repository's MIT RE-011-alt-evm-decoders harness
in scratch space. The unchanged wire-only build gave 1154, 1581, 1359,
2343, 2175 and 1070 bytes in table order. Sharing a u64 newtype that delegates
to the quantity decoder gave 1078, 1406, 1227, 2180, 2066 and 966. Using
defaulted Option<Address> for the first three destinations removed the
remaining extent differences. The mandatory addresses and u128 fields keep
their original decoders. This result does not uniquely identify private Rust
types or establish the ordinary array, map or JSON paths.

`census.py` reuses RE-008-staking-byte-sequences' FDE, diagnostic, masking and
unwind checks. `bodies.bin` contains unchanged compiler bytes. `census.json`
records hashes, raw unequal positions, all symbols and target bindings, CFI
and LSDA bytes. Across six relocation-qualified and zero raw-equal windows,
8259/8879 bytes agree before masking, 8227/8227 outside 163 four-byte
PC32, PLT32 or GOTPCREL fields with addend -4. A shifted start, truncation,
first opcode flip and each individual mask omission fail. A changed call
displacement passes the byte mask but fails the destination check.

The six FDE instruction streams and four exception tables agree. The
comparison excludes CIE, personality and independent placement. The checked
Location refers to serde_core/src/de/value.rs line 1096 column 17. Its
64-byte path matches after source path remapping. The shared Expected vtable
at 0x641ce90 has size 16, alignment 8 and fmt at 0x5c4f180. GOT references
resolve to 0x1681da0 and 0x635de30. Unwind resumes through 0x63f0a50.
Those links are observed bindings. Full linked data and callback identity
remain open.

Nine of eleven distinct direct non-PLT helper bodies match outside their own
object relocations, without further credit. The candidate OptionVisitor for
Address has 114 bytes against 271 at 0x26e5f50. The AccessList seed has 165
against 259 at 0x23406b0. Both mismatches are retained. Next, determine
whether a separately compiled destination conversion accounts for the
additional result handling at 0x26e5fcd. No transitive helper, whole-component
denominator, runtime or ELF identity claim follows.

## Reproduce

Run from the repository root with Linux x86-64, rustc 1.95.0, Python 3,
pyelftools, patch and the harness's locked dependencies cached. The build
uses the existing release profile with ThinLTO, optimization 3 and overflow
checks. Only static analysis and offline compilation are used.

```sh
p=research/work-items/RE-011-evm-tx-seq-17ff280
out=$(mktemp -d work/tx-seq.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_evm_seq_visitors_115.py tests/test_evm_sealedblock_seq_1802490_115.py
```

The first capture used `--write` on the first comparison. Registration used
`python3 -B "$p/register.py"` (adapted from RE-008-staking-byte-sequences)
and `make catalogue`. See `offline.log` for both replay results.
