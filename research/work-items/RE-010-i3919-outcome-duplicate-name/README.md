# RE-010 issue 3919 · Outcome duplicate name and description check (0x3c0a360)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `exchange`. The only references are three indirect calls through GOT slot `0x64e7e50` at `0x2c60ce7`,
  `0x55dd417` and `0x55ddb97`, inside the outcome deploy handlers `0x2c607e0`, `0x55dcf10` and `0x55dd690` (their
  literals include `incorrect question deployer` and `outcome limit exceeded`; see
  [RE-010-node115-exchange-outcome-deploy-limit](../RE-010-node115-exchange-outcome-deploy-limit/README.md), which
  attributes the same handlers to exchange). The owner table gives the function to the lead by proximity only
  (`crate:indexmap`), which the callers contradict.
- Claim: the complete .eh_frame FDE `0x3c0a360..0x3c0a5ab` (587 B) compares relocation-qualified with one Rust 1.95.0
  build of [main.rs](main.rs): 557/587 raw, 555/555 outside eight relocation fields. Every destination is checked in
  the target: three direct calls to FDE starts, two GOT slots of the `bcmp` import, the 38-byte literal
  `duplicate outcome name and description`, the bounds-check Location (`indexmap/src/map.rs:762:26`, line and column
  equal to the build) and the GOT slot of `panic_bounds_check`. One new window; no callee is credited.

# Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, capstone, GNU c++filt and Rust 1.95.0:

    d=research/work-items/RE-010-i3919-outcome-duplicate-name
    python3 -B "$d"/verify.py
    CARGO_TARGET_DIR=work/od cargo +1.95.0 test --release --offline --locked --manifest-path "$d"/Cargo.toml
    python3 -B "$d"/sweep.py
    python3 tests/test_outcome_duplicate_name_115.py
    sha256sum -c "$d"/MANIFEST.sha256

`verify.py` and the build setup come from
[RE-001-i3919-indexmap-u64-limit-update](../RE-001-i3919-indexmap-u64-limit-update/README.md) (opt-level 3, overflow
checks, ThinLTO, jemalloc, v0 symbols, vendored sources), with indexmap 2.10.0 / hashbrown 0.15.4 from
`src/node115-risk-spot-hold-release/vendor` instead of 2.7.1: the node Location for `&self.as_entries()[i]` is
map.rs line 762, which is that line in 2.10.0 (line 716 in a 2.7.1 build). `verify.py` builds twice from empty Cargo
homes, requires identical builds, compares the function and rejects eight corruptions. `sweep.py` rebuilds the
source variants listed below. [offline.log](offline.log) is the raw output of the four commands (workspace prefix
removed, cargo warnings on stderr dropped).

# What the body does

Arguments: `sret`, `self` (an `IndexMap<u64, Outcome>` at `+0x90`, SipHash keys at `+0xc8` and `+0xd0`), a question
(`u64` at `+0x30`, `BTreeSet<u64>` at `+0x38`) and the new outcome (name `String` at `+0`, description at `+0x18`).

1. Iterate `once(question+0x30).chain(set.iter().copied())`: the inlined Chain keeps the front `Option` tag and the
   btree `Iter` (next `0x37c4aa0`, an `Iter<u64, SetValZST>` instance) on the stack.
2. Look each id up: an empty map or a missing id returns tag `0x193` with byte 8; a one-entry map compares the key at
   bucket `+0x98` directly; otherwise hash `0x47172c0`, `IndexMapCore::get_index_of` `0x3ed2280`, bounds check.
3. If the record name (bucket `+0x40`) and description (`+0x58`) both equal the new ones (length test, then `bcmp`;
   the description length is tested before the name `bcmp` result), return tag `0x191` with the 38-byte literal.
4. Otherwise `Ok(())`, the niche tag `0x1a2` (as in the deploy-limit packet).

`State::outcome` exists only for the sweep variant `result_helper` and is never called by the committed build.

# Inferences

- The bucket is 0xa0 bytes with the record first and the key at `+0x98`, so the record is 0x90 bytes and 16-byte
  aligned (it holds some 16-byte-aligned field; `[u128; 4]` stands in for its first 0x40 bytes).
- Ids are `u64` outcome ids: the first is a single id stored in the question (a fallback outcome is assumed from the
  sibling handler literals `invalid fallback outcome`), then a set of ids.
- The error codes 8 (missing outcome) and the stand-in `ActionError` layout are not named from evidence.

# Source choices that the bytes decide

From [sweep.py](sweep.py) (offline.log): every variant changes one part of the committed source.

- `inline_iter`: writing the chain inline instead of through `Question::outcome_ids()` swaps registers in the iterator
  setup (15 differing lines).
- `map_get`: calling `self.outcomes.get(&id)` directly instead of an `Option`-returning helper merges the two
  name-length tests into one block (6 differing lines); `result_helper` (`Result`-returning helper) gives 595 B.
- `string_eq` (`String == String && ...`) gives 569 B: the comparison of `(&str, &str)` tuples is what loads the
  description before the name `bcmp`. `string_bitand` gives 596 B, `new_first` (operands swapped) 14 differing lines.
- The `exercise()` users of u64-keyed maps (copied from the dex-registry packets) keep the SipHash helper out of line.
  They are scaffolding and not claimed.

Names (`State`, `Question`, `Outcome`, `OutcomeSpec`, `ActionError`) are stand-ins; only offsets, widths and control
flow are evidenced.
