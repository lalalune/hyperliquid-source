# RE-004 #3908 · Unwind cleanup for signed perpetual amounts

Component `assets`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c6a201f3d929ab621c6d81e0a853e1f9382fce58`.
The shared checkout moved during the task. Replay at
`66408e33056a5a0d3bcf8d41857043857d9302e2` used unchanged inputs.

Does the Rust collector reproduce which failures update the partial length
and which call drops the output? The [existing comparison](../RE-004-i3908-a-perp-amounts/README.md)
left LSDA contents open. The [unwind ledger](../RE-002-node115-unwind-comparison/open.tsv)
lists this pair as `not-built` with 144 FDE bytes and 46 LSDA bytes.
Both complete exception tables now match without masking.

## Evidence

- Change types: non-ui
- Test results: Two independent Rust archives were byte-identical. Both replays matched [records.json](records.json) and rejected 1,760/1,760 mutations each.
- Proof of change: The [assets shard](../../byte-windows/assets-a-perp-amounts.json) binds the two functions to compiled bodies. Each new object supplies the corresponding call frame and exception table through its own relocations.
- Runtime logs: [Offline checks, tool versions, input digests and disassembly](offline.log). No captured code or probe was executed. Repository-wide checks belong to the coordinator.

All ranges are half-open ELF VAs. File offsets equal VAs in the unwind and exception sections. Subtract `0x1000` for `.text` and `.plt`.

| Function | FDE VA | Object / node FDE bytes | LSDA VA | Raw LSDA match | Frame comparison |
|---|---|---:|---|---:|---|
| Fold `0x37bf640..0x37bf82b` | `0x12135b0` | 84 / 80 | `0x2caa0c` | 26/26 | Four extra terminal DW_CFA_nop bytes in object |
| Collector `0x3d6edd0..0x3d6eed1` | `0x12601d0` | 64 / 64 | `0x3070e0` | 20/20 | Equal after resolving pointers |

### Observations

The incoming call at `0x42018f5` reaches the collector. The seven LSDA rows
use ULEB128 offsets and lengths, no type table and zero actions. Three rows
have cleanup destinations. The other four have zero landing offsets.
The fold's two following alignment bytes also match and are excluded from 46.

| Protected interval | Call VA | Destination | Landing VA |
|---|---|---|---|
| `0x37bf7f2..0x37bf7ff` | `0x37bf7f9` | GOT `0x64df830` → `0x1680c10` | `0x37bf813` |
| `0x37bf801..0x37bf80f` | `0x37bf809` | GOT `0x64df498` → `0x141e264` | `0x37bf811` |
| `0x3d6ee7e..0x3d6ee8e` | `0x3d6ee89` | Fold `0x37bf640` | `0x3d6eebc` |

The first interval also addresses Location `0x64768a8`. A trial check assuming
one relocation per interval failed here. Replay checks the final call's opcode
and displacement. The second landing starts with `eb 00` to the first.
Both paths store `[rsp+8] - rbp` through the pointer at `[rsp+16]` at
`0x37bf820`. The collector passes `rsp+8` to `0x3d963b0` at `0x3d6eec4`.
Both cleanups call `_Unwind_Resume@plt` at `0x63f0a50`.

**Inference.** The compiled fold and vector drop symbols support publishing
the initialized length before dropping a partial vector of name/amount pairs
on metadata unwrap or allocation error. This describes the static cleanup
edges. Whether a particular failure unwinds at runtime remains untested.

## Implementation and comparison

[build.sh](build.sh) compiles the Rust dependencies from the prior harness's
[lockfile](../RE-004-i3908-a-perp-amounts/harness/Cargo.lock) directly with
rustc 1.95.0, opt-level 3, overflow checks, 256 library codegen units and a
16-unit ThinLTO static archive. [probe.rs](probe.rs) keeps its entry reachable.
The Rust allocator bindings use the prefixed ABI. No C allocator build or
executable link is needed. New packet code is MIT.

[verify.py](verify.py) checks complete STT_FUNC bytes against the stored
Rust bodies, then checks the node outside 7 and 6 four-byte text relocations
respectively. Raw equality is 465/491 and 234/257. The 13 operand offsets,
symbols and destinations are in `text_xrefs`. No new text credit.

Header rows 55401 and 69426 lead to decoded FDEs. The CIE back reference
at FDE +4 is followed to the shared `zPLR` CIE at `0x103d604`. PC32 fields
for the code (+8), LSDA (+17) and CIE personality (+19 from CIE) are checked
by referent. The object DW.ref uses R_X86_64_64. The node's relative slot
`0x64efa28` names `0x5cad7b0`, rechecked against all 1,439 bytes of
[linked personality evidence](../RE-002-node115-std-vtable-link/linked-comparison.json).
The comparison preserves both raw records, checks range and CFI and reports
the fold length and padding difference separately. No LSDA field is masked.

Single-bit controls reparse actual object copies, mutating LSDA (368),
alignment (16), FDE CFI including padding (848), range (64), CIE initial
instructions (80) and six PC32 addends (384). All failed the comparison.

## Reproduce

From the repository root on Linux x86-64 with installed rustc +1.95.0,
Python 3.14, Bash, taskset and GNU binutils 2.47, offline and sequentially:

```bash
set -eu
P=research/work-items/RE-004-node115-i3908-pair-b
W=work/i3908-pair-b
N=artifacts/node/115/hl-node
mkdir -p "$W"
sha256sum "$N"
(cd "$P" && sha256sum -c MANIFEST.sha256)
for run in 1 2; do
    archive=$(bash "$P/build.sh")
    printf '%s\n' "$archive" > "$W/path$run"
    sha256sum < "$archive"
    python3 -B "$P/verify.py" "$archive" > "$W/replay$run.json"
    cmp "$P/records.json" "$W/replay$run.json"
done
cmp "$(cat "$W/path1")" "$(cat "$W/path2")"
readelf -rW "$N" | grep -E '064efa28|064df830|064df498|064ee178'
for span in 0x42018eb-0x42018fa 0x37bf7f2-0x37bf82b 0x3d6ee5d-0x3d6ee8e 0x3d6eebc-0x3d6eed1 0x63f0a50-0x63f0a56; do
    objdump -d -Mintel --start-address="${span%-*}" --stop-address="${span#*-}" "$N"
done
```

## Results and limitations

Two selected records only. Linked addresses, fold padding, diagnostic path
differences, allocator and transitive helper identity remain open. No registry
or gate change. Next, test whether the original codegen-unit ordering can
reproduce the 80-byte fold record without trimming padding.
