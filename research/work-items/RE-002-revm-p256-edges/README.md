# RE-002 #11387 #11388 #3929 · P-256 data and call targets in REVM

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0fb3774405 plus the [dispatch probe](../RE-002-revm-41-dispatch/README.md).
Can two builds with the same P-256 text be distinguished by their
references? All coordinates below are ELF virtual addresses, ends excluded.

## Observations

The provider at 0x64bff60 has a RELATIVE slot at +96 for 0x5bed640.
The wrapper's field +11 selects 0x64ec320, whose RELATIVE value is
0x5c1eae0. The wrapper qualifies and is outside the totals below.
Both the 14- and 17-unit builds yield **the same 29,695 bytes** across
20 complete functions reached from that edge. Five are raw-equal and
15 qualify after checking object relocations. Of 29,695 bytes, 29,196
agree directly and all 29,111 outside 146 four-byte fields agree.
Each target VA counts once, including the shared 11-byte subtle helper
at 0x168be60. The two builds receive no additional registry credit.

The two relocation graphs differ at 0x5c3be70..0x5c3c36e. The following
fields all have PC32 addend -4. The two literals each contain 01 and
both panic records identify subtle/src/lib.rs line 701 column 9.

| Field | Target | 17-unit defining object index | 14-unit index |
|---:|---|---:|---:|
| +1220 | 0x9426f1 | 15 | 10 |
| +1227 | 0x64c0490 | 15 | 10 |
| +1249 | 0x943e2b | 16 | 10 |
| +1256 | 0x64c0d30 | 16 | 10 |

In the 14-unit build +1220 and +1249 use a single section symbol,
and +1227 and +1256 use another single symbol. Each symbol would
need two addresses. That rules out a direct placement of this object
without duplication or rewriting. The 17-unit pair has distinct
definitions for the four destinations. This removes that contradiction
without establishing the original partition or final layout. Indices
in [records.json](records.json) start at zero in sorted revm-precompile
object order, followed by sorted p256 and crypto-bigint objects.

## Scope and controls

The comparison follows the object symbols corresponding to the three
direct fields at +31, +213 and +591 in 0x5c1eae0..0x5c1edda. They lead
to 0x5c168b0, 0x5c386f0 and 0x5c3be70. Two calls from the latter reach
0x5c1a680. Fields +827 and +846 reach 0x5c074c0 and 0x5c1a500.
Six field addends identify the same 96-byte constant at 0x943e40.
The encoded point paths at 0x5c386f0 and 0x5c172c0 use 0x64c0200.
Its (0, 56, 8) header and the method relocation at +24 lead to
sec1 Error Debug at 0x5c0bca0. All four words of its switch at
0x942590 resolve to instruction boundaries matching the object addends.
A one-bit change to each word fails that check.

The 146 fields comprise 74 references followed to compared bodies,
54 checked data references, 13 external references and five open data
references in the formatter. The latter start at +189, +248, +318,
+363 and +386. External destinations are 0x1680c30, 0x1681de0,
0x5bb11c0, 0x5c39290, 0x635de30 and 0x63f0a50. Data checks compare
whole literals, switch entries, the vtable or panic location file suffix
and line/column. Build-root paths and lengths differ. Code comparisons
mask only PC32, PLT32 and GOTPCREL displacement fields. No target operand
is inserted. FDE CFI agrees after trailing zero padding and 44 LSDA bytes
agree at the caller. Shifted starts and low-bit mutations fail for the
positive bodies. Removing the first relocation also fails where present.

The 13-unit build retains the 762-byte caller and subtle helper but
produces 506, 2,548 and 1,145 bytes for the three direct children
against 1,180, 373 and 1,278. With 17 units and the subtle 2.6.1
core_hint_black_box feature added to i128, even the caller changes
to 716 bytes. The traversal stops at unequal extents. These are
configuration controls. They do not establish a unique release,
the full REVM fork, or the missing simultaneous dispatch matches.

## Reproduce

From repository root on Linux x86-64 with cached sources and a fresh
work/i25edges, run the following static checks. The [script](build.sh)
uses the same locked harness, revm-precompile 41.0.0 secp256k1 rand
request removal, unmodified ecdsa 0.16.9, p256 0.13.2, primeorder
0.13.6, sec1 0.7.3 and crypto-bigint 0.5.5. Cargo adds a direct subtle
edge for feature selection. The replay checks the entire sorted package
list against the dispatch lock with only that edge added. All four
builds use the resulting lock, release opt-level 3, overflow checks,
ThinLTO, save-temps and five jobs. Each final link runs twice, with
unchanged dependencies cached. No captured binary or probe is executed.

```sh
p=research/work-items/RE-002-revm-p256-edges
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
sha256sum -c "$p/inputs.sha256"
python3 "$p/edges.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) records the extents and totals. The
per-build .bin files concatenate unmodified STT_FUNC contents at the
recorded source offsets. Use --write only to regenerate these and the
records. No gate change. Next test whether the separate data definitions
survive a build retaining both MSM functions and pairing at 0x5c1d370.
