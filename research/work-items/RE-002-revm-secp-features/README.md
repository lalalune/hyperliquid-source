# RE-002 #11388 #11387 #3929 · REVM secp feature comparison

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 80ec0ff75d. All addresses are ELF virtual addresses with exclusive
ends. Can one public build explain the two outstanding provider edges from
[the joint configuration](../RE-002-revm-joint-config/README.md), including
their Rust and native callees and the global context table?

## Findings

At 17 revm-precompile codegen units, the stock 36.0.1 release with
asm-keccak and keccak-asm 0.1.6 reproduces both direct methods and both
secp callees. It fails on the two methods of the Once table. In the same
local copy, removing just the secp256k1 dependency's rand feature request
reproduces both. This is a candidate manifest difference. Other feature
graphs, fork changes or compiler decisions could also explain the result.

[The offline log](offline.log) records 21 distinct complete FDEs in
delta-17. One is raw-equal (absorb), 20 qualify after excluding the 164
compiler relocation fields. Of 7,921 bytes, 7,371 agree raw and all 7,265
outside the fields agree. Each of the twelve builds repeats its final
ThinLTO pass. [Records](records.json) give complete extent and object
hashes, the differences, fields, destinations and offsets in each
configuration's unmodified concatenated source bodies. The 42 root checks
overlap this chain at two provider entries. Counts are separate.

### Edges and data

* At 0x64bff60 the provider table has 18 method slots. Slot +72 selects
  0x5bed5e0. Its field +23 reaches 0x5c1e640 through 0x64ec318. Slot +96
  selects 0x5bed640 whose field +11 reaches 0x5c1eae0 through 0x64ec320.
  The object table, constructor references, RELATIVE values and the
  complete two forwarding bodies agree.
* At 0x5c1e640..0x5c1ead8, fields +93, +344 and +560 reach three complete
  secp256k1-sys 0.11.0 C functions at 0x6339d40, 0x6339e90 and 0x6339b60.
  Fields +938 and +962 reach sha3-asm 0.1.9 absorb and squeeze at
  0x633a380 and 0x633a460. The single squeeze displacement selects
  KeccakF1600 at 0x633a2e0. Field +1142 refers to the recovery ID text.
  Field +1149 selects a debug table with method 0x5c1efb0 and +1156
  names the fork's bitcoin_secp256k1.rs at 15,52.
* Field +1077 reaches 0x64c1d28. The 40-byte table has two absolute
  relocations at +24 and +32. [The prior two-context probe](../RE-001-node115-secp-global-contexts/README.md)
  matched these methods in isolation. Here the 18-byte shim 0x5c4e200
  calls the 312-byte closure 0x5c4e0c0. Five closure references agree
  with the caller's global at 0x64fff48. Two caller locations agree with
  secp256k1/src/context.rs at 48,18 and 51,39. The path prefixes differ.
* The closure reaches native size, create, clone size and destroy at
  0x63399c0, 0x6339a50, 0x6339a10 and 0x6339ad0. The 125-byte create
  object is a retained negative with 103 raw matches and two fixed
  differences at +38 and +74. R_X86_64_REX_GOTPCRELX at +40 and +76
  refers to the illegal and error callbacks. The normal Cargo link
  changes both MOV opcodes to LEA and preserves the 125-byte extent.
  The independent linked symbol matches 119 bytes raw, with differences
  confined to those two displacements. All five linked references resolve
  to the named symbols. Both callback bodies at 0x5c4e560 and 0x5c4e4e0
  qualify separately. The negative object occupies its own source_offset
  in the same file and contributes no additional bytes.
* At 0x5c1eae0..0x5c1edda all three P-256 calls qualify in this build,
  including Signature::from_slice at 0x5c168b0, VerifyingKey::from_encoded_point
  at 0x5c386f0 and verify_prehashed at 0x5c3be70. The +476 constant
  agrees at 0x453dd0. At 15 or 16 units, the 733-byte function instead
  refers to primeorder's FromEncodedPoint and VerifyPrimitive. The node
  has 762 bytes. No child credit follows an unequal extent.

## Controls and interpretation

The two path builds use byte-identical Cargo.lock files. The effective
secp256k1 0.31.1 features in stock are alloc, global-context, rand,
recovery and std. Delta omits rand. In all three partitions only the two
Once bodies change among the measured functions common to both builds.
Both stock methods have 188 bytes. The crates.io build (6) has the
same misses as path stock. The manifest experiment changes no Rust file.
This is an offline provenance test only, with no change to production
dependency settings.

With keccak-asm 0.1.9 (9), all three partitions emit 802 bytes for
0x5c1e640 against 1,176 with 0.1.6. Only the keccak-asm lock entry differs.
The earlier probe without asm-keccak gave 807. This comparison cannot
separate 0.1.6 from the [other releases with identical Rust files](../RE-002-node115-tokio-revm-keccak/README.md).
A missing provider callee stops the corresponding traversal, so compare
the specific misses and denominators in the log.

The initializer, 23 descriptors and 18 provider slots select the 42
roots. Each roots array lists VA, candidate size, unlinked SHA-256 and
qualification. All four builds per partition have identical root body
hashes. At 15 units all 42 qualify. At 16 only 0x5beb600 fails. At 17
the misses are 0x5c1b980, 0x5c1c5d0 and 0x5c1d370. No one build here
qualifies the full union.

The masks cover four-byte PC32, PLT32 and GOTPCREL fields, plus the two
GOTPCRELX fields above. No target operand is written into a probe. Each
positive rejects a one-byte shift and a flipped first bit. The unlinked
Rust and C checks also reject omission of the first field and compare CFI
without trailing zero padding, with LSDA compared for the object length.
The two assembly functions and linked create use text checks only.
The selected edges do not close transitive calls, all vtables, import
bindings, full unwind records or final placement. No registry or gate
change. Next isolate the VerifyingKey inlining difference while retaining
the 15-unit root checks and test the effective feature graph in a broader
REVM build.

## Reproduce

From the repository root on Linux x86-64 with the public Cargo sources
cached, first reproduce the [joint probe](../RE-002-revm-joint-config/README.md)
through its build.sh. Use fresh work/i23sec and work/i23pair directories.
The scripts reuse work/i16b for dependencies, save post-ThinLTO objects
and use the standard release link with checked overflow. Only the compiler,
build dependencies and static readers run. Neither probes nor captures run.

```sh
p=research/work-items/RE-002-revm-secp-features
bash "$p/build.sh"
bash "$p/pair.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cc --version | head -1
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
sha256sum -c "$p/locks.sha256"
python3 "$p/compare_sec.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write only to regenerate the JSON and binary records from those
builds. Source provenance is pinned by the joint positive.lock and the
[lock and manifest hashes](locks.sha256). No crate source is redistributed.
