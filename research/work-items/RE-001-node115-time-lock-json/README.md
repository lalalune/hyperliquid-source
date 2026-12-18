# RE-001 #3929 · Time lock pretty JSON writer

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8310eb9258. Is the other serializer reached by the
[time lock monitor](../RE-012-node115-time-lock-monitor/) consistent with
the four fields of the [MessagePack arm](../RE-001-node115-runtime-config-rmp/)?

## Evidence

The monitor at 0x5a35f50 calls 0x50dee20 at 0x5a36408. The latter
calls 0x51ae3a0 at 0x50def62 and 0x51ae690 at 0x50defe8. The second
destination occupies [0x51ae690,0x51ae8fc) in ELF VA coordinates.
Its 620-byte .text FDE has no LSDA and is an unassigned S3 row.

* 0x51ae6af increments indentation after a check for the maximum value.
  The overflow path at 0x51ae8ef uses serde_json/src/ser.rs line 2022
  column 9. The unreachable arm at 0x51ae86a uses line 664 column 42.
  Both target location pointers resolve to 0x449ad3. Local source
  paths have different prefixes and lengths. Replay checks suffixes,
  lines, columns and the 59-byte target path length.
* 0x51ae6f3 writes the seen_time key. 0x51ae703 takes the address at
  +32 for the formatting call at 0x51ae74c. A colon followed by a
  space is stored at 0x51ae727 and again at 0x51ae7a0 for binary_hash.
  0x51ae7e1 passes the base, 32 input bytes and 66 scratch bytes to
  0x4e1c140. The last two keys socially_verified and quorum_verified
  use +44 and +45 via 0x5072220 at 0x51ae805 and 0x51ae82e.
  This supports the inferred hash, chrono time and two booleans.
  Names and original source types remain inferred.

## Implementation and comparison

[replies.rs](replies.rs) retains the method for the borrowed Vec sink
and PrettyFormatter directly. Flags supplies a second use of boolean
fields for optimization only. No compiler input contains target bytes.
The [object body](objects.bin) is unlinked. Two scratch builds agree
on the full body and [records](records.json), including 12 decoded CFI
rows with relative PCs. Of 620 bytes, 544 agree raw. All 540 bytes
outside 20 four-byte RELA fields agree. Replay checks each addend,
operand destination, literal, and the three indirect call slots through
R_X86_64_RELATIVE records. Every one-bit mutation at bit zero of each
byte and a one-byte truncation failed comparison (621 controls).

Eight callee bodies agree in size and outside their own object fields.
Their destinations, data, unwind records and nested calls remain open.
The local collect_str is 306 bytes against 316 at 0x4fcd720. No callee
credit, placed-byte claim, runtime validation or gate change. Next
compare the formatting adapter's cleanup after core::fmt::write at
0x4fcd792 and its reference to 0x649ff88.

## Reproduce

From the repository root on Linux AMD64 with rustc 1.95.0, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42.
[build.sh](build.sh) uses the locked RE-007 dex registry batch 4
harness offline and emits ThinLTO objects only for this probe. Replay
reads the captured ELF statically. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-node115-time-lock-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/t64a work/t64b; do
  python3 "$p"/replay.py --check "$out" > "$out.log"
  diff -u "$p"/offline.log "$out.log"
done
objdump -d -Mintel --start-address=0x51ae690 --stop-address=0x51ae8fc artifacts/node/115/hl-node
```
