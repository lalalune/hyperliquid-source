# RE-009 · Owned ABCI action groups

The sole target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The bounded question is how the two `state.rs:340:21` closures pair prior results with borrowed actions and when each worker calls the next check. Component `abci` remains incomplete.

## Evidence

**Change types:** non-ui

**Proof of change:** [The mapper](../../../src/node115-abci/src/actions/prepare.rs) keeps the prior error or calls the injected check. [The Rust probe](batch.rs) compiles that same row preparation in a Rayon zip and enumerate pipeline. [Compiler comparisons](compiled.json) bind both 246-byte closures and 54 library bodies to the ELF. [Worker records](workers.json) trace the status checks, row writes and cleanup tables. [Integration tests](../../../src/node115-abci/tests/prepare_action_group.rs) cover order, borrowing, errors, length mismatches and unwind.

**Test results:** Local Linux x86-64, base `043140db1f03cf49f10d462436a5f385ad28abb3` plus workspace changes, Rust 1.95.0. Both probe tests and 70 ABCI tests in each of debug and release passed. Clippy, formatting, five focused repository tests, catalogue checks and reproduction passed. See [the command log](offline.log) for the separate repository checks and their limitations. The full test suite was still active at capture. Repository verification encountered changing manifest mismatches outside this packet.

**Runtime logs:** [Redacted offline commands and output](offline.log), [raw local function bytes](bodies.bin), [external operands and raw differences](compiled.json), [caller-specific candidates and failures](linked.json). Only local Rust probes and tests ran. All observations about the node come from static inspection.

## Findings

* Calls at `0x5b38631` and `0x5b3a401` reach `0x5618890` and `0x5618990`. Each loads the borrowed vector length at +16 and the owned vector length at group +24. Unequal lengths reach the assertion with the location at `0x64aa260`. Equal lengths enter separate collectors and return the original borrow with the resulting vector. The existing live iterator at `0x229b760` leads to the third collector at `0x2ccda40`.
* Both 2,552-byte worker FDEs at `0x5b3c230` and `0x5b35f80` contain 481 decoded instructions. Their 85 different byte positions are confined to external PC-relative operands. This is a native pair comparison. Neither worker receives compiler identity credit here.
* In the first worker, `0x5b3c29c` and `0x5b3c2a6` scale the two lengths by 360 and 112. At `0x5b3c40f` the local position is added to the partition base. The compare at `0x5b3c46e` lets tag `0x1a2` proceed to `0x5921e20` and routes other prior results around that call. The second copy calls `0x5921480`. Tag `0x1a3` takes a separate loop exit before emission. The Rust model uses an optional prior error and iterator exhaustion. It does not accept raw discriminants as inputs.
* The write cursor starts 34 bytes into the output. Stores at `0x5b3c63b`, `0x5b3c640` and `0x5b3c645` place the action reference at +0, position at +16 and tag at +32. The cursor advances 144 bytes. The probe checks those offsets with a 360-byte opaque action and a 112-byte aligned optional status. Only the sizes, addresses and observed control flow are established. The two synthetic payload variants exercise ownership. Their names and payload fields have no assigned native meaning.
* [workers.py](workers.py) checks three distinct cleanup dispatchers. It reads signed relative table entries from the ELF and requires destinations on instruction boundaries. Each has 156 entries beginning at tag `0x3d`, 26 beginning at `0xf0`, seven nested entries under `0xc0`, and four high direct cases. The three tables agree in partition despite block placement differences. Cases `0x160`, `0x16f`, `0x17d` and `0x188` use direct comparisons. This gives dispatch targets, without assigning variant names or asserting interchangeable payload implementations. Six changed worker operands and eighteen damaged or truncated table controls are rejected.

## Limits and accounting

[check_groups.py](check_groups.py) uses the locked live probe from [the earlier batch packet](../RE-009-node115-abci-hash-batch-identity/README.md) to rebuild the Rayon and allocator dependencies. Its four profiles vary import thresholds and codegen units to expose individual symbols. These are local reproduction settings. The node build flags are unknown.

Each comparison requires an actual indexed .text FDE, complete decode and whole ELF64 STT_FUNC section. The only ignored bytes are four-byte PC32, PLT32 or GOTPCREL relocation operands from ET_REL with addend -4. They must match the decoded external fields exactly. The checks also change an opcode and a destination in each window. The latter passes the mask but fails destination readback. There are no changes to branch layout, instruction order, stack slots or constants.

* 56 full bodies cover 14,734 target bytes. There are 13,016 equal bytes before accounting for 512 displacement fields. All 12,686 bytes outside those fields agree. No full body is raw-equal. The two first-party closures contribute 492 bytes. The remaining 14,242 bytes are library specializations. Source bytes are stored once for shared specializations.
* At registration the first-party ABCI count was 137 windows and 34,133 bytes. The [fixed diagnostic subset](../RE-009-node115-abci-checkpoint-execution/ranges.tsv) has 18 of 41 qualified, covering 10,193 bytes. The other 23 cover 79,037 bytes. This subset measures neither the whole component nor the node.
* A qualified body does not establish the identity of every callee. The iterator at `0x29e2460` has the same local bytes and relocation fields for the enumerate wrapper and the specific owning iterator named by its caller. At `0x4f31e60` a 246-byte join cleanup matches, but the two thread-local callers refer to a 64-byte cold cleanup in their local profile. The slow closures' local collector is 445 bytes against 446 at `0x564bc00` and `0x564b740`. [The direct comparisons](linked.json) retain those mismatches with no alignment or additional credit.
* The library provides the ordered output of the mapper with a caller-supplied check. It does not reconstruct Rayon scheduling, the two native check implementations, every payload, or the full state transition. No milestone was advanced.

## Reproduction

From the repository root with the locked dependencies cached, Rust 1.95.0, Python and Capstone 5.0.7 available, run the following commands. Build products stay in ignored work directories.

```sh
p=research/work-items/RE-009-node115-abci-group-identity
export CARGO_NET_OFFLINE=true
python3 -B "$p/check_groups.py" --out work/abci-group-review
python3 -B "$p/workers.py"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --release --manifest-path src/node115-abci/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
