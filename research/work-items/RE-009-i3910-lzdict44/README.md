# RE-009 · #3910 · Raw LZ4 dictionary expansion for table blocks

The [safe Rust decoder](../../../src/node115-db/src/block_reader/block_contents/lz4.rs) now handles matches that begin in the SST's raw dictionary and may cross into the current output. Tags 4 and 5 use the same expansion logic. [659 offline cases](observations.tsv) agreed with two native decoder builds. All 12 LZ4 and LZ4HC dictionary tables failed without their history. All 12 decoded to **different bytes** when supplied a wrong dictionary of the correct length. The caller must associate history with the right table, even for a block whose stored checksum passes.

The sole target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured ELF was read statically. Native execution used only licensed sources and synthetic fixtures.

## Observed paths

[static.json](static.json) records instructions decoded from FDE starts, body digests and signed jump-table destinations. [verify.py](verify.py) authenticates the target, verifies the [earlier LZ4 link](../RE-002-node115-lz4-source-link/) and checks the address and operand relationships below.

* At `0x616c09d` the footer version selects the signed-offset tables at `0x97ba60` or `0x97bb64`. Tags 4 and 5 converge. Versions 0 and 1 read the low little-endian u32 at `0x616c6fe` and skip eight bytes. The newer path starts at `0x616c8a0`, uses the one-byte arm or `0x61bd4f0` for varint32, and joins at `0x616c71c`. The [blocks41 evidence](../RE-009-i3910-blocks41/) covers this framing and the upstream block fetch.
* After creating the stream at `0x616c73a`, `0x616c749` loads the dictionary object through the info pointer at +8. Its byte count at +0x38 controls the branch at `0x616c754`. A nonempty slice supplies its pointer from +0x30 at `0x616c868`. The call at `0x616c86c` goes to `LZ4_setStreamDecode`. The setter sign-extends EDX, stores prefix size at +0x18 and prefix end at +8, and clears both previous external fields.
* The call at `0x616c77c` goes to `LZ4_decompress_safe_continue`. A zero prefix reaches the ordinary decoder at `0x62eda96`. A destination equal to prefix end branches at `0x62ed864` to an adjacent-prefix implementation. Otherwise `0x62ed866` reconstructs the start by subtraction, and `0x62ed87d` forwards pointer and length in R8 and R9 to `LZ4_decompress_safe_forceExtDict`. The wrapper frees the stream at `0x616c78e`, sign-extends the result, and tests it for nonnegativity at `0x616c7a3`. The release path publishes the actual length. The encoded length bounds the destination.
* In the external decoder, `0x62ec854` loads a u16 distance. A match before output byte zero reaches `0x62ec8f8`, where short dictionaries need the extra history bound. The largest addressable distance is 65,535. `0x62ec90a` enforces space for five final literals. The source starts at the dictionary end minus the distance still outstanding after accounting for bytes already produced. At `0x62ec922` a match wholly inside history takes the `memmove` call at `0x62ec930`. A longer match first copies through the dictionary end at `0x62ec9ca`. It continues at output byte zero, with a forward overlap loop visible at `0x62ece10`. The other loop has corresponding bounds and copy paths at `0x62ecb12`, `0x62eceb0`, `0x62ecee7` and `0x62ed113`.

The same freshly compiled LZ4 1.9.4 object used by the native test was checked independently by [object.py](object.py) against the target. The two functions with relocations reuse RE-002's prior link destinations. The setter has no relocations. [All 8,754 bytes matched](object.log), with zero masks. Shifting each of the 28 destinations by one byte broke the corresponding comparison. This revalidates existing code evidence and earns no additional registry credit.

| Symbol | #115 address | Bytes | Fixups |
| --- | --- | ---: | ---: |
| `LZ4_setStreamDecode` | `0x62ed7f0` | 45 | 0 |
| `LZ4_decompress_safe_continue` | `0x62ed820` | 4,593 | 16 |
| `LZ4_decompress_safe_forceExtDict` | `0x62ec780` | 4,116 | 12 |

## Implementation and limits

The [patch](lz4.patch) reverses exactly to the blocks41 source hash `63c1258de47e6d926ff3729eca8ecdcfd056c8fa3643c66c1522315c400f4b2a`. The tested leaf hashes to `91310cf63635e90b101d6f13a0dc93f079cf8d501d07ca4e17a96266426823db`. Framing and length parsing remain byte-identical. `expand` supplies empty history. `expand_with_dictionary` checks the dictionary back-reference before extending output. A crossing match consumes only the necessary suffix, then the existing overlap expansion repeats the newly available bytes. The caller provides the output cap, reservation and initially empty destination. A failed partial output is discarded by the caller.

The decoder preserves the previous rejection of zero distance, rejects dictionary lengths outside the signed native interface, and requires the current output length to fit the declared cap. Rust-only checks cover zero distances, capacities above `i32::MAX` and a prefilled output larger than its cap. No claim is made about oversized C++ casts, allocation failures or all malformed inputs. Dictionary discovery belongs to the [table reader evidence](../RE-009-i3910-dicttable44/). This leaf does not authenticate the history or establish full reader, storage or node equivalence.

## Independent replay

[reference.cc](reference.cc) calls the release RocksDB 8.1.1 `LZ4_Uncompress` wrapper with the real `UncompressionDict` and `GetCompressFormatForVersion`. Linker wrappers count the native calls and check the actual history and input suffix. For all 500 nonempty-history decoder calls, a separate direct run with adjacent prefix storage checks the second branch and requires identical successful output or rejection. The pinned and current LZ4 releases generated the same 14 [fresh compressed streams](streams.txt) through LZ4 and HC APIs. [probe.rs](probe.rs) compiles the production leaf, its patch-recovered predecessor and the repository varint codec with unsafe Rust forbidden in the probe. The empty-history path is checked against its predecessor on each parseable input.

| Fixture family | Cases |
| --- | ---: |
| blocks41 table and boundary cases | 27 |
| [dicttable44](../RE-009-i3910-dicttable44/fixtures.txt) LZ4 and HC tables, removed and substituted histories | 48 |
| 14 native streams framed at all six versions, with and without history | 168 |
| 33 synthetic history and error cases for both tags at all six versions | 396 |
| Invalid headers and high fifth varint bytes | 20 |

The [native output](pinned.raw) and [Rust output](rust.raw) contain complete decoded bytes. `-` means empty success. `reject` means failure. Native columns after the output are dictionary loads, decode calls, capacity and signed return. The full pinned and current native captures were byte-identical. There were 375 expected outputs, 12 successful substitutions with different output and 272 rejections. Of 659 inputs, 644 reached the stream decoder. [cases.py](cases.py) reconstructs the corpus including 65,534 through 65,537 bytes of history, longer dictionaries, maximum distance, partial use of preceding output, repeated overlap, two matches, overlong prefixes, truncation and capacity errors.

From the repository root with the pinned ELF, Python and Capstone, run the static and retained-output checks.

```sh
p=research/work-items/RE-009-i3910-lzdict44
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
```

The [full replay](replay.log) used a single low-priority core on an existing Linux x86-64 Boat worker with GCC/G++ 13.3, rustc 1.95.0, the same read-only [RocksDB build](../RE-009-i3910-blocks41/README.md) and the locally cached `lz4-sys-1.9.4.crate` checked by `build.sh`. The native build can be reused from `blocks41` or prepared there with its documented locked offline command. Pass the Cargo target directory containing `debug/build` and the cached archive.

```sh
scratch=$(mktemp -d)
bash "$p/replay.sh" "$native" "$crate" "$scratch/probe"
```
