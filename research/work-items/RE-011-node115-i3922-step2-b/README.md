# RE-011 · #3922 · System transaction sender lookup under the read lock

Worker b, lalalune/hyperliquid-source #3922, component `evm-rpc`.
Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `b796ac147b2f6bf74a207912dc972869861e0ea7`. New code is MIT.

**One new complete function candidate.** The 1,950-byte Rust reader at
`[0x2a35640,0x2a35dde)` matches after placing 46 object relocations.
The builder at `[0x232dff0,0x232e7c5)` still lacks a compiled match.
No registry, progress, production source or gate edits.

## Evidence

- Change types: non-ui
- Proof of change: [lookup.rs](lookup.rs) and [meta.rs](meta.rs) recover the
  two token scans inside the profiled read. With identical compiler settings,
  constructing the address with a mutable buffer leaves 40 differing bytes.
  Using the repository's existing address constructor removes all 40.
- Test results: Two clean serial builds produced identical reader objects.
  All 204 sender outputs agreed with interpreted #115 instructions. All 52
  comparison corruptions failed and six independent interpreter mutations
  changed their witnesses.
- Runtime logs: [Offline replay](offline.log), [Rust test output](rust-test.log),
  [synthetic inputs and outputs](vectors.json), [raw bytes and records](records.json).
  Only independently built code ran. The coordinator handles repository checks.
  No network, live PR query or submission.

## Reproduce

From repository root on Linux x86-64, with Python 3.14.10, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0 (f2d3ce0bd).
GNU objdump 2.47 was used for initial inspection.

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-step2-b
w=work/i3922-step2-b
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x232dff0 --stop-address=0x232e7c5 artifacts/node/115/hl-node > "$w/lead.asm"
python3 -B "$p/verify.py" > "$w/replay.log"
cmp "$p/offline.log" "$w/replay.log"
```

The original capture used `python3 -Bu "$p/verify.py" --record`.
Default replay checks all generated evidence, ignoring only elapsed time at
the end of the Rust test log. That log stores one JSON string per line of
stdout, preserving the trailing space and blank lines from libtest. Joining
the decoded strings restores the original stdout with SHA-256
`ca7b940063357a118cf9cbf064820dbad95d2a25499ad6b8a541f37e0e7756aa`.

[build.py](build.py) creates short-lived copies
under the assigned work directory. It pins [inputs](inputs.json), using
local base blobs if the address source or sibling metadata drift. Replay
does not inspect HEAD, current registrations or generated progress.

A replay from another checkout first changed the complete object digest
from `dc51b70c…` to `2dff0931…` with the same 1,950-byte function. Cargo
included the external path dependency identity in Rust symbol names. A
workspace-local vendor link now gives the temporary manifest relative
paths to those same sources. Replays in two separate roots reproduce
`bb721aea9aeb4ceafb25fe3a27c7a4dabac95b6327828ae28831caecc3e3d460`.
The function, alternate body, relocation destinations and negative
controls are unchanged.

The starting point is the [profiled reader](../RE-012-node115-profiled-reads-01/harness/)
with its actual vendored parking_lot 0.12.3 dependency. The harness omits
the unrelated jemallocator dependency and its build-only dependencies from
the copied manifest and lock. The sampler crate carries the concrete token
accessor. The test links the default allocator. No node Cargo graph is
proposed. The release build uses edition 2024, opt-level 3, overflow checks,
ThinLTO, 16 codegen units and one Cargo job. Each clean build runs

```sh
cargo +1.95.0 rustc --offline --locked -j1 --manifest-path "$out/harness/Cargo.toml" --target-dir "$out/target" --release -- -Csymbol-mangling-version=v0 -Clinker="$out/collect"
```

The collector retains only the reader and sampler codegen objects.
The first build also compiles the alternate expression. The second runs
`cargo +1.95.0 test --offline --locked -j1 --manifest-path "$out/harness/Cargo.toml" --target-dir "$out/target" -- --test-threads=1 --nocapture`
on the same Rust lookup with [cases.rs](cases.rs). The test receives inputs
only. Temporary builds are removed between runs.

## Scope and ownership

The [prior builder](../RE-011-i3922-system-tx-builder-115/README.md) checked
JSON output and the untracked scan. The [location packet](../RE-001-node115-loc-edge-2a35cd3/README.md)
pinned one guard. The [lock scopes](../RE-001-node115-foundation-lock-scopes/README.md)
matched the outer wrapper. The [RPC read closures](../RE-012-i3924-evm-rpc-profiled-lock-closures/README.md)
left this larger reader open. The previous i3922-a/b and pair-a/b packets
cover log filtering, extension ownership, HTTP response copying and error
builders. Step2-a covers the archive point read.

At the original base and on recheck at
`9399f2ea19666cb6a844538f691cfa87da205e80`, fp-evm-rpc.json has 287 rows,
135 first-party. The full catalogue across shards has 168 first-party RPC
windows covering 190,369 bytes, 10 raw and 158 relocation-only. Neither the
builder nor this reader overlaps a registered window or unequal extent.
The intervening [call-target update](../RE-011-i3922-evm-rpc-call-targets/README.md)
tracks already registered vtable methods separately. They receive no credit here.

The owner table gives the reader an assets *lead* from an inlined Location.
The assets inventory lists only the foundation wrapper as caller. The
197-function RPC inventory excludes this reader. [candidate.json](candidate.json)
proposes RPC allocation for review based on the captured application
closure and both verified calls through the generic wrapper. This does
not revise that denominator or establish exclusive ownership.

## Binary observations

All addresses are link-time ELF VAs with exclusive ends. PT_LOAD translates
file offsets. The verifier reads the unwind header and checks each FDE's PC
and range, then disassembles from the start. The caller chain is bounded
to the three recorded functions.

| Call VA | Destination | Role |
|---|---|---|
| 0x2a0bdc8 | 0x232dff0 | block system transaction builder |
| 0x232e36d | 0x29ba3d0 | outer lock scope |
| 0x29ba44a and 0x29babee | 0x2a35640 | sender lookup |

The builder references `system_txs_by_block` at 0x5eb259 and the
evm_rpc/src/evm_store.rs 627:32 Location at 0x642dc60. The reader uses an
indirect 20-byte result and a three-pointer environment. The state pointer
is read at lock +0xb00. At 0x2a35751 and 0x2a358cd the two paths read the
token vector pointer and length at +0xb0 and +0xb8. Rows are 0x158 bytes,
with presence at +0x12c and the contract at +0x12d. A match tests native
tag +0x80 and index +0x88. The first match returns twenty 0x22 bytes for
the native token or 0x20, eleven zeros and a big-endian u64 index. A miss
returns zeros.

An initial local indexed lookup compiled to 1,901 bytes without the
unwrap calls. An enumerated iterator retained an extra byte-offset counter
and produced 1,966 bytes. The selected model specializes the established
[spot accessor](../RE-004-i3908-b14-token-users-and-pairs/harness/l1/src/spot_meta.rs)
on the row type in a separate crate. Keeping its source coordinates
reproduces the Location at 0x64768d8, uniquely identified by RELATIVE
addend 0x432b6f and (19,119,33). The extra comparisons at 0x2a35793 and
0x2a35913 branch to that same diagnostic on equality. Entry requires
nonzero length and each back edge exits on equality before rechecking
the index. Thus neither guard fires on these valid scans. Inverting either
guard reaches the unwrap hook. The exception table sends their calls to
0x2a35daa and 0x2a35da8, respectively, converging on shared unlock.

## Comparison and limits

| Full extent | Raw equal | Equal outside fields | Equal after placement |
|---|---:|---:|---:|
| Mutable buffer control | 1,726/1,950 | 1,726/1,766 | 1,910/1,950 |
| Existing erc20_system_address | 1,766/1,950 | 1,766/1,766 | 1,950/1,950 |

The control writes the leading byte then copies the suffix. The existing
[constructor](../../../src/evm-rpc/src/system_tx.rs) prepares the index
bytes first. This restores the two bswap orderings and the zero-result
register order. [body.bin](body.bin) is the complete unplaced STT_FUNC.
The only masked bytes are 23 PC32, 10 PLT32 and 13 GOTPCREL four-byte
fields, each checked against decoded operands. For 66-prefixed SSE instructions
Capstone can report a two-byte displacement. The verifier checks ModRM,
the signed four bytes and instruction end directly.

Placement uses the [sibling's bindings](../RE-012-node115-profiled-reads-01/cases.json)
and constant/slot records at 0x2a42560, the unique spot Location and
the unwrap helper's unique slot. It computes S + A − P with the compiler
addend, using the GOT slot as S where required. No reader displacement
is used as an input. Both vtables at 0x6411220 and 0x63fe250 have their
headers, two method slots each and relocated method bodies checked as
supporting data. Method placement uses observed helper addresses.
The reader's FDE 0x116c768 has matching augmentation and frame program
after stripping trailing NOP padding. All 76 LSDA bytes at 0x251af8 match,
including 11 call-site ranges. Raw CIE, personality and whole unwind
section identity remain open.

[oracle.py](oracle.py) reuses the prior static interpreter with synthetic
clock, sample, recorder and panic hooks. Each of 68 inputs runs with
tracking off, tracking with no writer, and tracking with a waiting writer.
A plus denotes a match, a minus an absent contract, two hex digits the
index of one differing byte. Cases include empty and absent rows, duplicate
precedence, all 20 byte positions, and indices 255 and 256. With the
synthetic waiting writer the interpreter observes a sample divisor of 50
and 250 ns reported after release. Only addresses and release are compared
to Rust. Controls reject truncation, a branch change, CFI and landing-pad
corruption, each omitted relocation, swapped clock destinations and a
changed REPORT addend. Separate prefix and native-branch mutations change
both tracking paths.

Opaque padding, sampler and recorder stubs, the outer scope model and the
selected crate boundary are reconstruction choices. No claim covers
contention, original instrumentation semantics, the private source form,
a linked executable, node execution or component identity. The next
unresolved question is how the builder at 0x232dff0 lowers its envelope
packing switch at 0x232e496 and cleanup into a complete matching body.
