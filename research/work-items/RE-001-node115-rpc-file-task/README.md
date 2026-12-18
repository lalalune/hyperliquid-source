# RE-001 #3929 | Consensus RPC file task and output cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. This extends the [reader paths](../RE-001-node115-heartbeat-config/)
using their membership snapshot at 9f757598e451611aa7126ef988a698cb2985461c
plus the two local reader comparisons. No acceptance or registry change.

## Evidence

The consensus member 0x5a79730 has both the format string ending
in /override_consensus_rpc_c_signers.json at 0x5a798f7 and the
node/src/consensus/rpc.rs 218:31 Location at 0x5a799eb. It loads
async_loadp at 0x5a79d97 and base/src/lu.rs 116:5 at 0x5a79ddb.
The LEA at 0x5a79e54 puts 0x64ba480 into RSI. The next instruction
stores it at rsp+0x90. The path is a candidate for the task input.
The full path data flow across future states remains open.

The seven relative relocations beginning at 0x64ba480 have the
following destinations. The role names follow the licensed
[Tokio raw task table](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/task/raw.rs).
The version is a layout reference. This table lacks the drop, size
and alignment prefix that the previous trait-object scan requires.

| Slot | Inferred role | ELF VA | Bytes |
| ---: | --- | ---: | ---: |
| 0 | poll | 0x5a96140 | 1626 |
| 1 | schedule | 0x5a97c40 | 21 |
| 2 | dealloc | 0x5a97bf0 | 68 |
| 3 | try_read_output | 0x5a90520 | 208 |
| 4 | drop_join_handle_slow | 0x5a922d0 | 458 |
| 5 | drop_abort_handle | 0x5a91060 | 128 |
| 6 | shutdown | 0x5a97ef0 | 308 |

The poll body references tokio/src/runtime/blocking/task.rs 32:14
and the blocking task diagnostic. It reaches the foundation reader
at 0x5a9631b after loading base/src/fu.rs 195:32. Its only direct
call to 0x5a44190 is at 0x5a96612, in the cleanup path. The two
calls connect the reader and cleanup without assuming that task
tables are Rust trait objects.

The scan starts at **every** relative relocation to 0x5a97c40. All
37 are slot 1 of seven consecutive FDE pointers followed by three
unrelocated words. Each base has one RIP-relative LEA in a different
caller. Only the above caller is a member of the eight review sets.
The other 36 tables have the same seven destinations and words
(88, 32, 48). The RPC table has (96, 32, 48) and shares only the
scheduler. Keep 13 distinct method intervals (5,408 bytes) for 259
slots. Ten are raw equal and two relocation-qualified in the pinned
catalogue, all twelve tagged vendored-crates. The RPC poll remains
uncompared. Treat it provisionally as shared Tokio code with an
inlined application call. These are external edges for consensus,
with no extra first-party members. The bounded scan does not
cover other scheduler implementations.

## Implementation and comparison

[unwind.rs](unwind.rs) drops an optional result with an anyhow error
or a vector of 20-byte arrays. The two-word argument probe reproduces
0x5a44190..0x5a441cb. Negation overflow takes the indirect error-drop
edge. The next niche and a zero capacity return without freeing.
The allocation branch multiplies by 20 and passes zero flags.

Two clean builds match 56 of 59 bytes raw and all 55 fixed bytes.
Only offset 55, R_X86_64_GOTPCREL with addend -4 for _rjem_sdallocx,
is masked. Target slot 0x64df4a0 resolves to the registered native
allocator 0x635de30. The object and target FDE instructions agree
after the CIE and start pointers. There is no LSDA. [records.json](records.json)
retains the FDEs, bytes, both symbols, original operand, slot and
destination, table and caller records, and the equal-length negative
build. A 21-byte stride changes fixed offsets 38, 39, 40 and 44.
The check rejects both length changes and every single-byte low-bit
flip, including in the slot displacement. The 0x64ba430 table
rejects substituting a sibling poll on scheduler similarity alone.

The stride independently supports the vector layout in the reader
packet. The Rust type name, actual error dispatch object, precise
source owner of the cleanup, linker placement and transitive identity
remain unresolved. Keep this comparison supplemental. Next compare
the entire 0x5a96140 poll using a blocking closure that calls the
reader with a captured path.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0, ThinLTO, four CGUs and checked overflow. The script uses the
locked [RE-009 writer probe](../RE-009-node115-abci-rmp-u64-serialize-field/probe/)
for anyhow 1.0.86 and tikv-jemallocator 0.6.0. Run from repo root with
cached dependencies and two fresh output directories. No target or
probe execution.

```sh
p=research/work-items/RE-001-node115-rpc-file-task
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for out in work/rpc-file-a work/rpc-file-b; do
  bash "$p/build.sh" "$out"
  python3 -B "$p/replay.py" "$out" >"$out/run.log"
  diff -u "$p/offline.log" "$out/run.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
