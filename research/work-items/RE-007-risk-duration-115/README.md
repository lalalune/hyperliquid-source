# RE-007 #3916 · Special-price duration check at 0x366f900

Risk · Linux x86-64 node #115 · SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The [previous unmatched Rust probe](../RE-007-risk-oracle-special-duration/)
had 464/740 equal bytes without normalization. The new Rust build has
**681/740 raw and 676/676 equal outside 16 four-byte relocation fields**.
This replaces one comparison without extending its bounds or counting either
shared search helper again. No gate change.

## Evidence

[offline.log](offline.log) preserves both builds, raw object bytes, the complete
target disassembly, selected caller instructions, controls and compiler options.
[records.json](records.json) records the source hashes, each difference, actual
object RELAs, data and callee identities, and raw unwind records.
All addresses below are unrebased ELF VAs. The sole target FDE covers
`0x366f900..0x366fbe4`, file `0x366e900..0x366ebe4`. Decoding consumes all
740 bytes with internal jump destinations on instructions and one final return.

* Calls at `0x538141e` and `0x5381496` use slot `0x64e64a8`, ECX selectors
  one and zero, and XMM0. Nonzero AL bypasses the proposed price store.
  At `0x366f926..0x366f93f`, the check saves both the tag and the adjacent
  qword before requesting cleanup on a tag other than 418. The qword is
  read as an integer only on success. The prior provider CFG check at
  `0x4209430` is replayed, including the zero guard at `0x42095b8`.
* The configuration provider at `0x4209a50` writes three separate bytes at
  result +16, +17 and +18 on a hit. This check consumes +17 only for
  mode zero, forces false for one and exits for other modes. The model
  leaves +18 opaque. The +8 tolerance is clamped with MAXSD.
* Tree and deque lookups reach `0x35bf030` and `0x4558710`. The stored
  unsigned price is at value +48. A missing or zero stored price, failed
  conversion or deviation at least the tolerance enters the tracker path.
  A strictly smaller deviation clears the entry at owner +120.
* The tracker has a binary64 limit at +0 and 12-byte records at +8 and +20.
  The first record is initialized only if its first dword is zero. The last
  record is always updated on this path. Elapsed seconds and nanoseconds
  return in RAX and EDX. A negative whole part with a positive fraction is
  converted to a signed remainder before division by 1e9. Negative elapsed
  values clamp to zero. The code-8 call requires an active flag and a
  duration strictly above the limit. Otherwise the same flag is returned.

## Implementation and comparison

[evaluate.rs](evaluate.rs) and [books.rs](books.rs) adapt the earlier MIT
probe. Keeping the price as a `MaybeUninit` payload through cleanup, copying
a borrowed lookup key and ending the policy scope after acquiring the tracker
reproduce the target loads, branches and stack-slot reuse. A shorter policy
scope during exploration left 19 stack-offset differences. The model uses
`Option<Stamp>` with a nonzero first word. Original types, field names, unused
arguments and the full timestamp validity domain remain inferences.

The registered [evaluate.bin](evaluate.bin) is the unmodified STT_FUNC from
the relocatable object. Six PLT32, four GOTPCREL and six PC32 fields have
addend −4. The verifier checks the actual signed displacements, four GOT
RELATIVE destinations, all ten complete callee FDEs and both raw search
helpers (338 and 761 bytes). It verifies the five numeric pool objects and
the 24-byte caller Location, its path relocation and the path bytes. The
observed path `l1/src/clearinghouse/oracle/reference_oracle.rs` and coordinates
`211:25` are explicit build inputs via rustc path remapping and whitespace
in a temporary source copy. That metadata agreement is by construction.
No instruction is patched. The CIE matches and the main FDE matches from
the range field through the end. Each search FDE has one extra alignment
word in the object. CIE distances, initial PCs and final placement differ.

[fixtures.rs](fixtures.rs) supplies eight local test doubles. The verifier
checks the linked executable's function and operand targets before crediting
its 2,520 cases per build. Cases cover both selectors, wrapped deque and
multi-level tree lookups, missing prices, conversion errors, rounding at
2^53 and 2^63, NaN, infinity, adjacent doubles, equality, first and repeated
updates, event order and return values. Five changed Rust builds fail the
fixtures and the byte comparison. Mutated calls, data, slots, instructions,
truncation and a missing relocation are rejected. Helpers behind the four
local forwarding functions and four imported calls are outside this identity
claim. No target execution, original Cargo graph, integrated link, vtable or
whole-node identity is claimed.

## Reproduce

From the repository root on Linux x86-64 with an existing ignored `work/`,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (LLVM 22.1.2).
The three standalone standard-library Rust inputs need no package resolution.
The command runs two clean builds and the controls. Only rebuilt Rust executes.

```sh
p=research/work-items/RE-007-risk-duration-115
python3 -B "$p/verify.py" >work/risk-duration-115.log
cmp "$p/offline.log" work/risk-duration-115.log
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next, recover how the configuration provider combines a per-key override
with all five defaults, including independent mode and flag changes.
