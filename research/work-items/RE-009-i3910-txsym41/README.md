# RE-009 / #3910 · Identity and failure paths of the archive transaction setters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `1bdddf242ac2536315b5dd94124278076208a1f1`.
All node observations are static. No node or compiled probe ran.

**The five call fields in the EVM conversion at `0x176d6c0` remain open.**
Retain 5,568 of 5,588 raw bytes. Two builds of the same Rust source have
identical linked setter code, tables, callback methods, locations and unwind
records, yet disagree on the transaction type at all five addresses.
The checked state transitions, errors and cleanup behavior agree under the
assumptions below. This adds no registered text, data, unwind or milestone credit.

## What the compiler preserves

[Wire40](../RE-009-i3910-wire40/) checked the success path and four rank
predictions. [Setter41](../RE-009-i3910-setter41/) found no additional static
users. Here [probe.rs](probe.rs) passes the five concrete upstream
`Signed::new_unchecked` function pointers to `black_box`. The declarations
come from the actual Alloy 2.1.1 and primitives 1.7.3 dependencies used by
the archive. The constructor in signed.rs lines 36–41 creates a fresh
`OnceLock<B256>` and supplies the already computed value through a closure.
The probe performs no hash calculation. The source order is Legacy, 2930,
1559, 4844, 7702, numbered 0 through 4.

[sweep.py](sweep.py) changes only `-Cmetadata=trialN` across 1,024 rustc
1.95.0 compilations. It follows each typed reference through the constructor's
PLT32 relocation to the cold initializer, its table and both absolute method
references. A separate v0 build preserves all five type names in both constructor
and initializer symbols. The legacy sections sort by mangled symbol.
All 1,024 ET_REL objects differ. They agree on the unlinked bodies of the five
initializers and both callbacks, table bytes, CIEs and CFA programs.
[trials.tsv](trials.tsv) contains all 120 orders for each of the constructors,
setters, tables and the sequence of table ranks in setter order.
For example, `34120` means the first setter selects table 3 when both lists
are sorted by address and numbered from zero.

[link.py](link.py) takes the first pair with different labels in **every**
position for each of those 120 rank sequences. The object bytes must match
the first run. It follows the linker through the symbol-bearing PIE and
compares these observations at absolute image addresses.

* The five setters and both callbacks, including every displacement.
* All five 40-byte tables, both resolved method addresses, both source
  Locations, filenames, Once and panic slots and their resolved targets.
* Each method's raw FDE, CIE and eight-byte search entry including addresses.

[The first pairs](pairs.tsv) agree in 83 cases and disagree in 37.
For node sequence `34120`, trials 149 and 610 placed the FnOnce shim in
sections 35 and 37 respectively. Its address moved from `0x14500` to
`0x14510` along with its frame and table references. This motivated a
**post-comparison** control. [shim.py](shim.py) rebuilt the 317 objects in
those 37 classes. Every original disagreement had different shim sections.
Taking the first label-disjoint pair sharing the shim section yields
[37 agreeing pairs](second.tsv). The original failures remain recorded.

Six trials have the node's sequence. Five share one full set of observations,
SHA-256 `f76b080a1c7b45a161589f369125131f94c15f6d10721f012c2ad3b41a05ed81`.
The following example comes from [links.json](links.json) and was separately
[rebuilt](replicas.log). These addresses are in the two Rust probes.

| Probe setter | Trial 265 | Trial 441 |
|---|---|---|
| `0x14393` | Legacy | 7702 |
| `0x143dc` | 7702 | 4844 |
| `0x14425` | 2930 | 1559 |
| `0x1446e` | 1559 | 2930 |
| `0x144b7` | 4844 | Legacy |

The executables, caller relocations and symbol names differ. The experiment
shows why the inspected local records cannot in general recover type order.
It does not reproduce the original compiler graph, intervening hash initializers
or entire node link. An independent original link map could still help.

## What actually differs in node #115

**Disclosure.** The earlier archive-callee README includes the measured mapping
and was read for source provenance. No human blinding is claimed. No mapping
is proposed. Before analyzing the image, [image.py](image.py) checks its
digest and erases the entire conversion, dispatch table, FDE, header row and
292-byte exception gap. It omits the header row from the search and rejects
reads of those spans. Both `0xcc` and `0x90` fills give the same results.
It never restores those bytes or uses a caller digest to choose a permutation.

Among 47 73-byte matches outside compiler fields, two groups of five also
match both 51-byte callback templates. The prior disjoint `0x176ce80` method
identifies the relevant group. Its table ranks are `34120`. The other group
gives `12043`. These are [the observations](records.json) for the first
group, in address order with no assigned transaction types.

| Setter | RELRO table | Return PC from Once | Physical FDE | Search entry |
|---|---|---|---|---|
| `0x176d04d` | `0x64107c0` | `0x176d091` | `0xccda18` | `0xbae12c` |
| `0x176d096` | `0x64107e8` | `0x176d0da` | `0xccda38` | `0xbae134` |
| `0x176d24c` | `0x6410720` | `0x176d290` | `0xccdaf8` | `0xbae164` |
| `0x176d295` | `0x6410748` | `0x176d2d9` | `0xccdb18` | `0xbae16c` |
| `0x176d2de` | `0x64106b8` | `0x176d322` | `0xccdb38` | `0xbae174` |

All tables have header words 0, 8, 8. Their only dynamic relocations are at
+24 and +32 for `0x176d380` and `0x176ce80`. All setters share the Once
Location `0x64106e0`, std sync/once.rs line 219 column 20, and both callbacks
share the failure Location `0x6410860`, column 49. Their caller-specific
addresses remain visible to stack inspection or a backtrace. Their compiler
unwind programs agree by role, with no local personality or cleanup table.

## Forced paths, poison and unwind

[flow.py](flow.py) checks 99 reachable instructions including both callback
successors of `0x5c87d50`. It compares actual transfers with the
[system library objects](sysroot.json), checks the dynamic imports and follows
the exception table. State zero returns immediately. On a nonzero state
each setter passes force 1. Once saves the distinct table at `rbp-80`, kills the incoming
RCX at +77, and reloads that slot at +240 solely for the +32 callback at
+244. The method overwrites RAX at +6 before reading its incoming value.
It ignores the OnceState argument, including the poisoned flag.

* The low two state bits encode complete 0, running 1, poisoned 2 and new 3.
  Bit 2 (mask 4) marks waiters. The check covers all eight low-bit patterns
  without asserting they are all reachable from the fresh stack cell.
  Complete returns. Forced 2 and 3 try to acquire as 1 while retaining the
  waiter bit. A failed compare-exchange reclassifies the returned word.
* Running 1 tries to mark 5. For an unchanged 5 the code waits using Linux
  syscall 202, operation `0x89`, expected 5, no deadline and all bitset bits.
  EINTR rechecks the word. A different value or other result reloads it.
  A hypothetical self-wait with no outside change has no progress transition.
  The valid copy path makes no nested call, so it cannot cause that re-entry.
* The method clears the captured input pointer before testing it. A present
  input copies both 16-byte halves and publishes 0. A missing or twice-consumed
  capture takes the Option unwrap diagnostic through `0x1680c10`, then
  `0x1680e60`, `0x1680e80` and the panic entry at `0x5c826c0`. This is a
  conditional path. A normal fresh Rust reference is non-null.
* If that call unwinds, the Once LSDA at `0x3ff368` maps [232,247) to
  +492. The handler exchanges 2 and resumes the saved exception. Both
  exchanges wake up to INT_MAX via `0x81` if the old word had mask 4 set.
  The ordinary poison diagnostic belongs to the unused non-forced switch.
  This agrees with the earlier [Once poison analysis](../RE-005-node115-bridge-request-mutation/withdrawal-once-poison/)
  on the shared routine. Here a fresh setter can recover from poison because
  its own callback does not branch on that flag.

The caller continuation uses only the [unlinked compiler model](../RE-009-i3910-dep-archive-callee/build.json)
whose code outside the five fields and LSDA were previously verified. Fields
4918, 4941, 4964, 4987 and 5010 have landing pads 5333, 5260, 5165, 5092
and 5019 respectively. The pads test the correct cell's state. States 0, 2
and 3 proceed to cleanup, with type-specific drops for 1559, 4844, an
indirect method for Legacy, 2930 and 7702. Others take the invalid-state
panic path. Cleanup joins the resume call at +5577. Each protected cleanup
has its own panic-in-cleanup edge. The unchanged caller PC chooses the pad
regardless of setter permutation.

All 120 bijections give one checked protocol relation and 120 physical
identities. The comparison assumes valid memory, the SysV ABI, ordinary
runtime imports and the same external interleaving. It excludes stack-aware
hooks, instrumentation, source identity, scheduler fairness, arbitrary memory
corruption and claims about the panic runtime beyond its entry.

## Reproduce offline

From the repository root with the pinned artifact, Python 3.12 and
Capstone 5.0.7, [Mac](replay.log) and [Linux](linux.log) replays agree.
Both include 16 rejection tests.

```sh
p=research/work-items/RE-009-i3910-txsym41
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

For full compiler reproduction use Linux x86-64, rustc 1.95.0 and binutils
with the same archive dependencies. The run used one low-priority CPU on
existing Boat 09 and read the previously built
[archive dependency set](../RE-009-i3910-tx-hash/build.sh). Archive hashes
and flags are in [sweep.log](sweep.log) and the scripts. Changing compiler,
dependencies, linker or paths can change exact output hashes. The first
sysroot extraction assumed a plain .rodata prefix. The final collector
derives .rodata.unlikely from the actual text section name.

```sh
d=work/txsym41-objects
a=work/txsym41-archive
bash research/work-items/RE-009-i3910-tx-hash/build.sh "$a"
deps="$a/target/release/deps"
export PYTHONPATH="$PWD/tools"
python3 -B "$p/sweep.py" "$deps" "$d"
python3 -B "$p/link.py" "$deps" "$d"
python3 -B "$p/shim.py" "$deps" "$d"
python3 -B "$p/sysroot.py" > "$d/sysroot.json"
for f in trials.tsv pairs.tsv links.json sections.tsv second.tsv sysroot.json
do
    cmp "$p/$f" "$d/$f"
done
```

[linker.log](linker.log) and [shim.log](shim.log) retain the first failures
and follow-up. The short static replay checks the stored experiments. Rebuilding
the probes independently verifies each link. New scripts and probe source are
MIT. Upstream Rust and Alloy material retain their original terms.
