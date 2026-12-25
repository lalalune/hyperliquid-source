# RE-002 #11364 · Which builds recover three disputed call-site ranges?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
Scope is build provenance for foundation and node-runtime. The six open cases in
[the earlier investigation](../RE-002-i11364-callsite-windows/README.md)
are the denominator. All addresses are ELF virtual addresses.

## Evidence

Three of six callers have new Rust witnesses for the entire normalized record.
[The raw comparisons](records.json) include every tested body's bytes, relocation
fields, target destinations, raw CIE, FDE, LSDA, decoded rows, actions and type
entries. The three callers cover 595 bytes of code, 224 FDE bytes and 67 LSDA
bytes. All three bodies require relocation normalization. None is raw equal.
The helper and twin below are controls outside that denominator.

| Caller | Raw code bytes equal | Outside relocation fields | FDE bytes | LSDA bytes | Witness |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x1542210` | 247/275 | 247/247 | 76 | 37 | map |
| `0x5a4c620` | 169/188 | 164/164 | 76 | 18 | local |
| `0x5a4e770` | 115/132 | 108/108 | 72 | 12 | local |

### The shared tail call

Rebuilding the locked [wave 6](../RE-012-i3927-node-runtime-first-party-logic-wave6/harness/)
and [wave 7](../RE-012-i3927-node-runtime-first-party-logic-wave7/harness/)
probes gives the earlier LSDA differences. In the target, the jumps at
`0x5a4e770+0x20` and `0x5a4c620+0x5f` both go through GOT `0x64e4cb8`.
Its relative relocation names `0x5a8e7c0`. That 57-byte helper has no LSDA.
Its two allocator transfers both go through `0x64df4a0` to `0x635de30`.

[arc.rs](arc.rs) emits the caller and helper together in a library object.
A public payload holding a byte vector keeps the shared Arc call indirect.
Private drop helpers keep the other cleanup calls direct. With the list root
enabled, LLVM marks the actual `Arc::drop_slow` definition `nounwind`. Both
callers and the helper match code outside relocations and all unwind fields.
The helper matches 51/57 raw bytes and 49/49 unmasked bytes.

Adding only `--cfg may_unwind` lets the payload destructor panic. LLVM removes
`nounwind` from the helper and emits 182 bytes there. The two unlinked callers
retain identical bytes and relocation records. The compiler adds one four-byte
LSDA row per caller, exactly reproducing both older mismatches. For the 132-byte
caller the row covers [0, 69). For the 188-byte caller it covers [58, 111).
Neither span assigns a landing pad. This demonstrates a sufficient compiler
condition for the observed change. The target's original partition remains open.

Two further controls separate code, destinations and record placement.

- The 132-byte twin `0x2c9b1b0` uses the same Arc slot, but its direct helper
  call at +0x45 reaches `0x2c9cbf0` instead of `0x5a4fc50`. Its LSDA matches
  the may-unwind variant. The may-unwind helper itself fails the extent check.
- Omitting the list root moves the 188-byte caller to the end of the emitted
  `.eh_frame`. Its FDE grows from 76 to 80 bytes with exactly four extra
  `DW_CFA_nop` bytes. The LSDA stays equal. This is recorded as padding.

### The map drop

[tree.rs](tree.rs) uses a String key and an aligned 72-byte value whose inline
destructor calls a private out-of-line helper that can panic. A second root
drops a vector of such maps. The 275-byte map cleanup has a protected call
at [209, 214) to `0x1538720`, landing at +248. The earlier stored compiled
LSDA started the protected span at +187. The intervening 22 bytes set up the
argument. The new record includes the target's action at +251. Removing only
the panic branch produces a 250-byte function without an LSDA. That negative
control cannot bind the target extent. The earlier +187 row is read from the
digest-bound packet, not a fresh rebuild of its broad sorting harness.

### Three ambiguous candidates

The original codec record names `Result<VecDeque<String>, serde_json::Error>`.
[The variant ledger](../RE-002-i11364-build-variants/results.tsv) names the
same `Annotation` candidate and two observed records at all three addresses.
The earlier call-site packet used `Hip3Schema`. All three target LSDAs are
identical, and all three bodies match one 123-byte unlinked codec body outside
the same six relocations. Five resolved references agree, including the call
at +0x44 to `0x3f38b20`. The jump at +0x3b discriminates them.

| Caller | Tail target | Target FDE extent |
| --- | --- | ---: |
| `0x3f1b650` | `0x3f3b450` | 189 |
| `0x3f219a0` | `0x3f404c0` | 135 |
| `0x3f25bd0` | `0x3f429c0` | 225 |

The alias check verifies the original source and target body hashes and all
six destinations. The ledger's equal verdict is historical. No new codec
object is claimed. Supplementary offline `codec_decode` builds at 1 and 16
codegen units were stopped under host load before they emitted objects.

## Reproduce

The offline run used Darwin arm64 with Python 3.12.14, rustc/cargo 1.95.0,
LLVM 22.1.2, the Linux x86-64 Rust target and cached locked dependencies.
Run these commands at the repository root.

```sh
p=research/work-items/RE-002-i11364-pair23-B-lsda
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh" work/i11364-lsda
```

Use a new output directory. [Offline log](offline.log) records the run and
hashes. [replay.sh](replay.sh) builds both originals at 16 CGUs and ThinLTO
with the existing cross-build allocator override and no final link. The two
new probes use one CGU, library object emission, level 3 optimization and
overflow checks with the wave 6 allocator rlib. Each positive probe compiles
twice and the complete object files must agree. The target is only read.

## Comparison and limitations

[compare.py](compare.py) uses the shared #115 reader. It requires complete
FDE extents and rejects a flipped first instruction byte on each bound body.
Each code mask is one object relocation of four bytes, addend −4, PLT32 or
GOTPCREL. The negative helper also has PC32 data references and fails on
extent before code comparison. There are no instruction relaxations. The
CIE personality pointer is compared by resolved name through slot
`0x64efa28`. The FDE CIE link, initial location and LSDA pointer are
compared via the referenced record, bound start and table. Range, CFA program
including padding and LSDA bytes are compared directly. All parsed type
lists are empty or absent. No extra padding is silently stripped.

The private finish routines model unwind boundaries. The original payload
types, the private helper implementations, vtable and data placement,
the exact production crate graph and the original CGU assignments remain
unknown. No new window registration or gate is requested. No whole-section
or linked-node comparison was performed. The next discriminating check is to
bind each 123-byte caller to a build that also reproduces its own tail target.
