# RE-002 · Alloy fixed and parameterized transaction hashing

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All **18,042 linked bytes match** over 18 complete FDEs. The [original
inputs](input.bin) agree on 16,341 bytes. Three registered signed
encoders already had a partial link. The gain over all 18 registrations
at `18535e4cf238a488f4165d51bd394e466ba24fe5` is 1,689 raw-equal bytes.

| Methods | Native starts | Bytes per method | Fields per method |
| --- | --- | ---: | ---: |
| Fixed-tag 2930, 1559, 7702 | 0x16d8c50, 0x174bed0, 0x1768190, 0x1769d00, 0x29886c0, 0x2988bb0, 0x4e2c7a0, 0x59fb820 | 1,253 | 34 |
| Fixed-tag 4844, 2930 | 0x176f0b0, 0x176f5a0 | 1,254 | 34 |
| RLP signed 2930, 7702, 1559 | 0x43290b0, 0x43292b0, 0x43294b0 | 503 | 6 |
| Parameterized 4844 | 0x43296b0 | 872 | 22 |
| Parameterized 7702, 1559, 2930 | 0x4329a20, 0x4329d90, 0x432a100 | 871 | 22 |
| EIP-2718 encode with type 4844 | 0x432a470 | 516 | 6 |

## Evidence and limitations

* [check.py](check.py) reads pinned, unmodified compiler bytes from
  [fixed tags](../RE-002-node115-tokio-alloy-fixed/README.md),
  [typed hashing](../RE-002-node115-tokio-alloy-hash/README.md),
  [TxHashable](../RE-002-node115-alloy-typed-tx-hash/README.md) and
  [ThinLTO wave 4](../RE-002-node115-thinlto-wave4-census/README.md).
  The three census sections agree with independent 503-byte compiler
  hashes in the typed hashing capture, which supplies the relocation
  metadata. The two 1,254-byte methods use their original canonical
  field labels. Two other TxHashable models independently confirm the
  corresponding fixed-tag bodies. The shorter bytes 1.12.2 and
  keccak-asm 0.1.9 controls fail the required lengths.
* The checker withholds all 452 compiler fields and repeats the FDE
  search with fills 00 and ff. It assigns equivalent bodies by the
  orders in the earlier probes. In particular the three 871-byte bodies
  are identical before linking, as are the three 503-byte bodies.
  Type-specific helper choices are hypotheses grounded in the prior
  evidence. Rotating them changes the native comparison.
* The [BufMut placements](../RE-002-node115-tokio-alloy-trie-bufmut/README.md)
  supply reserve groups. The [imports checker](../RE-002-node115-tokio-alloy-trie-imports/check.py)
  locates all 14 compatible tables. Picking the first matching drop
  above each text site selects nine of them. These give the two direct
  BufMut methods and the ordered groups of source descriptors. Three
  groups have rlp.rs 42:13 immediately before the table and 62:9
  immediately afterward. In the other groups both descriptors follow
  the table. The header descriptor follows both in each case. The
  [anchors](anchors.json) pin validated length and field methods and
  Ruint encoding. Compiler symbols connect the four parameterized hash
  bodies to their four signed encoders.
* GNU as preserves the compiler bytes and ELF64 RELA fields. Rust-lld
  22.1.2 resolves 124 PC32, 66 PLT32 and 262 GOTPCREL fields in the
  assigned layout. Both [primary](links.json) and
  [alternate](alternate-links.json) metadata replays agree on all
  [linked bytes](linked.bin). Each rejects 176 alternative bindings,
  452 displaced fields, 36 shifted ranges and 18,042 individual byte
  flips. [offline.log](offline.log) includes both runs and the isolated
  placement checks.

The original bytes release, complete Cargo graph, original type identities
and whole-node equivalence remain unresolved. The comparison uses
observed layout. No target instructions enter the link and no captured
binary, compiler probe or projection ran.

## Offline replay

The linked results reuse prior compiler captures. See the original
packets for rebuilding the captures. From the repository root use
Python with assertions, pyelftools, Capstone, GNU as and Rust 1.95.0.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-typed
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-typed.XXXXXXXX")
python3 -B "$p/check.py" "$out/first"
python3 -B "$p/check.py" "$out/second" --bytes-version 1.12.1
cmp "$out/first/placed/normal" "$out/second/placed/normal"
```
