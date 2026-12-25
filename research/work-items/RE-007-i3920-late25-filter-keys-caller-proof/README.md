# RE-007 #3920 · dex-registry filtered key selection

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `67e4c2e9fbab12b463dc5025c96ea566b0611673`.
The bounded question is when the three registry callers use the filtered
collector and what reaches the same output slot on the bypass.

## Observed in the ELF

All addresses are VAs. The verifier decodes the five PC-relative FDE ranges
using their common zPLR CIE and disassembles each extent. The three caller
prefixes save RSI in R13 and compare the full R8 against 1 (49 83 f8 01).

| Caller | JNE destination | Filter call → collector | Output / iterator relative to RSP | Join |
|---|---|---|---|---|
| 0x2a84e60 | 0x2a84ed4 | 0x2a84fd7 → 0x22b2120 | +0x280 / +0x550 | 0x2a84fdc |
| 0x5582180 | 0x55821f6 | 0x55822f9 → 0x5aca0f0 | +0x228 / +0x490 | 0x55822fe |
| 0x5585290 | 0x5585306 | 0x5585409 → 0x5aca0f0 | +0x228 / +0x490 | 0x558540e |

* On inequality each caller saves R9 in RBX, sets EDI to 8 and calls
  through slot 0x64df480. A null result branches away. Success stores RBX
  through RAX and writes [1, RAX, 1] at the output before jumping over the
  collector. This path does no map lookup or predicate check.
* Equality reads [R13+0x6c8]. The high-bit-only sentinel takes the tree
  path, which forms a tag from the non-null test of [R13+0x6d0]. The ring
  path uses stride 0xb8 and tag 2. Both reach the same nine stack stores.
  RDI points to the output and RSI to that iterator. Both collectors save
  RDI in RBX and RSI in R15, test tag 2 and check the word at value +0x48.
* In each collector and the prior compiled candidate, exhaustion after the
  slice swap at +0x6c branches to +0xa9. XOR clears EAX. Only #115 computes
  RDX = RAX + 8 before TEST RAX,RAX. The JNE back to the predicate cannot
  fire. Both write [0,8,0] at the caller output and jump to +0x2e3 to
  return its address. Initial exhaustion at +0x10d goes directly to those
  stores. This explains a local control-flow difference at the boundary.

## Rust and comparison

`src/node115-dex-registry-l1map-filter-keys/b/src/main.rs` declares
`selection.rs`. Its select_keys models the successful branch using raw
u64 selector and key arguments and the existing library's filtered_keys.
The CLI exercise remains unchanged. The standalone Linux object has a
103-byte select_keys symbol. With fewer arguments RDX/RCX carry the selector
and key. The equality branch calls filtered_keys via relocation. The other
branch preserves RCX, allocates eight bytes and writes the singleton. The
two paths join at +0x4c. This probe checks a function boundary separately
from the target's inlined iterator construction.

The verifier reads the two registered windows and the #3916 bodies and
records by repository-relative path. It checks both SHA-256 values per
window, compares every byte directly, then excludes seven four-byte fields
after checking their resolved destinations. Raw agreement is 727/813 and
728/813. Both have 61 differences outside those fields starting at +0x82.
Neither window qualifies. The selector corruption control flips the immediate
from 1 to 0 independently in each in-memory caller and requires rejection.
Native tests cover absent and rejected explicit keys, a selector with low
word 1 and high word nonzero, empty and all-rejected inputs, a wrapped
deque, tree ordering and a predicate with only bit 63 set.

## Replay

From the repository root with work/ present, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 with the Linux x86-64 standard library
installed, run offline. The verifier builds the existing keys and l1map
modules directly with edition 2021, -O and overflow checks, then compiles
the adapter object and runs only native independent Rust tests. Its temporary
files live under work/. The locked Cargo test separately uses the full
workspace including the vendored allocator and serialization dependencies.

```sh
p=research/work-items/RE-007-i3920-late25-filter-keys-caller-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/target" cargo +1.95.0 test --offline --locked -j1 \
  --manifest-path src/node115-dex-registry-l1map-filter-keys/Cargo.toml --workspace
```

## Local results

On macOS arm64 the replay diff was empty, all three locked workspace tests
passed and rustfmt 1.95.0 --check passed. The replay used a temporary copy of
the #3916 packet under work/ with the assigned source and linked ELF inputs.
Running `python3 -B tests/test_dex_registry_l1map_filter_keys_115.py -v`
in that mirror with offline Cargo, one job and TMPDIR under work/ passed
the committed-body and shard tests. The existing native rebuild test failed
with `no post-ThinLTO codegen-unit objects`. Its object scan requires ELF
and the default macOS build produces Mach-O. Rebuilding the original ThinLTO
collector on Linux remains outstanding. The explicit Linux object probe here
covers the new adapter only.

## Limits

The allocation slot's implementation, allocation failure, downstream
processing, valid selector domain, value type and field meaning remain open.
The map and Vec interpretations are inferred from the data flow. No full
caller match, helper closure, whole-node equivalence or gate change is claimed.
The next question is which upstream constructors supply R8 and R9 and whether
any selector beyond 0 and 1 is reachable.
