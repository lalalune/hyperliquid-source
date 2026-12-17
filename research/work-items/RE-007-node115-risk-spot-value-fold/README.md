# RE-007: node #115 spot balance value fold 0x3bf4cb0 (partial, not registered)

- Component ID: risk (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 hl-node #115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Window: complete .eh_frame FDE 0x3bf4cb0..0x3bf4f9f (751 B), FDE record 0xe4f7b0
- Result: PARTIAL. Built 764 B for 751 target bytes; 139 raw-equal bytes;
  first non-relocation difference at +0x2a (a rel32 branch displacement that
  only moves because the body size differs). After normalising branch
  targets and rip displacements, 112 of 198 target instructions align with
  the 197 built instructions (difflib matching blocks).
- Source: src/node115-risk-spot-value (MIT), indexmap 2.10.0 and hashbrown
  0.15.4 from crates.io. rustc/cargo 1.95.0, opt-level 3, codegen-units 1,
  overflow-checks.
- Gate: no gate change, no window registered.

Semantics of this body were already decoded by the fees lane
(research/work-items/RE-004-node115-vlm-accounting/spot-base). This packet
only adds a compiled comparison.

## Reproduce

    CARGO_HOME=/usr/local/cargo bash research/work-items/RE-007-node115-risk-spot-value-fold/replay.sh

results.txt is the output of that command on the reference box.

## Observations (binary)

1. rdi = self, rsi = &user (passed straight to IndexMap::get at
   0x4716cc0 with rdi = self + 0x370), rdx = an opaque context pointer
   forwarded to 0x3bf61d0. Returns the u64 sum in rax.
2. After the lookup the dword at 0x64fd9a8 is tested; nonzero calls
   std Once::call (GOT 0x64df9f0 -> 0x5c87d50) for the static at
   0x64fd958 and resumes. The selected pointer is the lookup result or
   0x64fd958 (cmovne). 0x64fd9a8 - 0x64fd958 = 0x50, the size of the
   per-user spot state, consistent with LazyLock<SpotUserState> whose
   data precedes the Once.
3. The first word of the state is tested with neg/jno: i64::MIN selects a
   BTreeMap form (root +8, height +0x10, length +0x18) iterated by an
   out-of-line call to 0x37c4880 (registered as
   alloc::collections::btree::map::Iter::next; its node layout has 8-byte
   keys at +8 and 24-byte values at +0x60). Otherwise the four words are
   VecDeque capacity, pointer, head, length with 32-byte rows, iterated
   inline as two slices (iterator tag 2).
4. Per row (token key at +0, first value word = total): token 0 adds
   total / 100; other tokens call GOT 0x64e78d0 -> 0x3bf61d0(self, token,
   ctx); null adds 0; otherwise GOT 0x64e71b8 -> 0x434f790(total, token,
   ptr, false, self + 0x10) returns Option<u64> (None -> 0). Token 1 and a
   token whose name (self+0x30 Vec, stride 0x158, name ptr +0x38, len
   +0x40, bounds checked through 0x64df830) is exactly HYPE are not
   capped; all others are capped at 10^16.
5. The sum uses checked add; on carry it calls GOT 0x64e4ea8 -> 0x4524e40
   with edi = 0 and Location 0x64765d0, then saturates and continues.

## Inferences

- Source shape in src/node115-risk-spot-value/src/main.rs:
  self.user_states.get(user).unwrap_or(&EMPTY_STATE), a two-variant
  SmallMap { Small(VecDeque<(usize, TokenBalance)>), Large(BTreeMap) }
  iterator, and a Wei AddAssign that reports then saturates. The
  prologue, lookup, LazyLock fast path, deque path and per-row body
  reproduce instruction for instruction (modulo displacements).
- At default opt-level 3 the BTreeMap Iter::next is inlined into the
  candidate (1313 B). The target keeps it out of line. Marking the Large
  arm with std::hint::cold_path() keeps the call out of line (764 B).
  That hint is an inference used to reach the shape and is not claimed as
  the original source.

## Unknowns / remaining differences

- The target builds the BTreeMap iterator branchlessly (setne, conditional
  length load, height loaded unconditionally); the candidate branches to an
  all-zero path. This accounts for the block of differences from +0x46.
- Stack slot order differs: the target keeps the token vector pointer at
  rsp and length at rsp+0x50 with the iterator at rsp+8; the candidate
  uses rsp+0x10, rsp+0x8 and rsp+0x18.
- Negative variants (139 raw-equal or worse): arm order in iter();
  inline / inline(always) / no attribute on iter() and next(); tuple vs
  field mapping in the deque arm; variant order of either enum; cold hint
  in iter() only (same 139), in both iter() and next() (75); lto = thin
  with 1 or 16 CGUs (same 139); opt-level 2 (1281 B) and s (692 B);
  -inline-threshold 50/150 without the hint (791 B, 104 raw-equal).

## Offline rebuild (RR-03, #3929)

The crate now uses the indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 trees in
`src/node115-risk-spot-hold-release/vendor`, so `replay.sh` runs with an empty `CARGO_HOME`. The rebuilt body
is the same as before (SHA-256 `01c93f38a250123a...`), so the comparison is still partial: 560
non-relocation differences. `results.txt` is from this build.
