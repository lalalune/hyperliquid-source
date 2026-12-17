# RE-001-node115-shared-source-rule-h-census

Registry-wide AGENTS rule (h) census for Linux x86-64 node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Read only: this packet changes no registry entry and flips no gate.

Question: how many registered node #115 windows take their credit from a source body that other windows also reuse, while their relocation-masked sites reach different callees, `.rodata` literals or data slots?

## Method

`census.py` loads the live registry and groups node115 windows by source body (source path, offset and body SHA-256). For each window, every PC-relative relocation field (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX) is resolved from the authenticated binary as P + disp32. The addend is a property of the instruction, so it is equal for equal source bytes. Within a group, windows are clustered by their full destination vector. A group *disagrees* when it has more than one class. One compiled body can describe at most one class, because its relocation symbols name one set of callees and data. Windows outside the largest class are therefore a **lower bound** on rule (h) failures. All windows of disagreeing groups are the **upper bound**, because which class (if any) the source actually describes is unknown. Absolute (R_X86_64_64) and TLS fields are not checked.

## Observations (registry at the commit in `offline.log`)

- node115 windows: 100,425. Shared-source groups: 3,805, holding 15,540 windows / 10,110,459 B.
- Disagreeing groups: **3,314**.
- Lower bound, windows outside the largest class: **9,692 windows / 6,734,051 B**. Of these, 2,113 windows / 2,308,531 B carry no dependency tag and 7,579 / 4,425,520 B are dependency-tagged.
- Upper bound, all windows of disagreeing groups: 13,693 windows / 9,755,426 B.
- Largest source packets by lower-bound bytes:

| source packet | windows | bytes |
|---|---:|---:|
| `RE-002-node115-deps-wave-content` | 576 | 1,164,754 |
| `RE-010-alt-action-serializers` | 1,756 | 996,083 |
| `RE-008-alt-vote-trackers` | 800 | 939,946 |
| `RE-008-alt-staking-decoders` | 477 | 454,070 |
| `RE-002-node115-elf-rmp-struct-readers` | 136 | 402,217 |
| `RE-011-alt-evm-decoders` | 297 | 343,476 |
| `RE-008-alt-epoch-records` | 99 | 255,453 |
| `RE-008-alt-state-decoders` | 265 | 235,737 |
| `RE-002-i3929-harness-same-extent-census` | 794 | 176,706 |
| `RE-002-i3929-dep-coverage-wave1` | 77 | 137,238 |
| `RE-002-node115-elf-json-small-map` | 123 | 132,991 |
| `RE-002-node115-deps-wave-newtypes` | 296 | 104,935 |

- First-party components (no dependency tag): the lower bound against the bytes currently registered for that component.

| component | windows | lower-bound bytes | registered bytes | share |
|---|---:|---:|---:|---:|
| foundation | 796 | 1,025,282 | 3,165,772 | 32.4% |
| action-wire | 532 | 482,517 | 1,336,978 | 36.1% |
| staking | 43 | 303,165 | 610,687 | 49.6% |
| abci | 426 | 238,591 | 594,174 | 40.2% |
| evm | 23 | 149,577 | 459,808 | 32.5% |
| assets | 44 | 32,185 | 133,486 | 24.1% |
| consensus | 50 | 22,958 | 185,104 | 12.4% |
| exchange | 21 | 18,715 | 115,172 | 16.2% |
| info-api | 120 | 13,760 | 94,453 | 14.6% |
| vaults | 16 | 10,113 | 65,479 | 15.4% |
| orderbook | 19 | 3,931 | 144,563 | 2.7% |
| fees | 8 | 2,982 | 63,759 | 4.7% |
| risk | 2 | 1,694 | 164,125 | 1.0% |
| action-dispatch | 6 | 1,574 | 246,038 | 0.6% |
| l1-shared | 3 | 1,387 | 37,909 | 3.7% |
| dex-registry | 4 | 100 | 210,846 | 0.0% |

The full breakdowns, including dependency-tagged rows, are in `offline.log` (`breakdown.py`). The member ids of every disagreeing group, with the largest class listed separately, are in `census.json` (`groups`).

Spot check without the registry (`spot.py`): the RE-008-alt-vote-trackers alt-decode3 windows 0x17b14f0 and 0x478c440 share one 455 B source body, and 427 of their 455 bytes are equal. At +143 the `lea` loads 0x641ccb0 in one and 0x6497718 in the other. At +222 and +336 the calls reach 0x1b9b290 in one and 0x497a650 in the other.

The component FDE twins of RE-001-node115-foundation-fde-twins do not appear as disagreeing, since d5a97f0071 retired the twins whose destinations differ.

## Inference

Most of these windows are monomorphizations of one generic function, such as serde visitors, rmp/json decoders, drop glue and collection helpers. They were compared against one compiled instantiation with relocation fields masked. Their non-relocation bytes are equal, but under rule (h) the source does not describe them, because each calls other instantiations or reads other vtables and literals. Their bytes are relocation-qualified but not attributable to the committed source as built.

## Unknowns and limits

- Which class in a disagreeing group the committed source really produces. That needs the relocation symbol names of each source build, which most packets do not commit.
- Windows whose relocation list omits a field are compared only on the listed fields.
- Absolute and TLS relocations are not resolved here.

## What this does not do

It does not retire windows. Retirement belongs to the owning lanes, or to an owner decision on #3929, as for the upper-twins (a1def25854) and component twins (d5a97f0071). The dependency-tagged share (mostly `foundation/vendored-crates`) is also not first-party credit under rule (i).

## Reproduce

    bash research/work-items/RE-001-node115-shared-source-rule-h-census/run.sh

`census.json` depends on the live registry, so the counts move as the registry changes. `tests/test_shared_source_rule_h_census_115.py` checks the committed output for internal consistency and runs the binary-only spot check.


## Later refinement

This census compares destination addresses. A twin that has its own copy of a jump table (entries relative to the table base) or of a string literal at another address therefore counts as disagreeing, even though the contents are equal. [RE-001-node115-rule-h-cgu-copy-split](../RE-001-node115-rule-h-cgu-copy-split/README.md) decodes those cases and also separates callees that are CGU copies. Use its `different` verdict for retirement decisions. The bounds above remain the strict destination-equality counts.
