# RE-004 #3908 · Compiled spot TWAP views

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `75ac873a2a21732445f18a81b10253ae1b1e398e`. Independent MIT Rust
probe under `harness/`. The bounded question is whether the two state
conversions can reproduce the entire view, including the fields omitted
from the earlier scalar replay, and where their compiled code diverges.

The [existing unit packet](../RE-004-node115-spot-twap-view-units/README.md)
establishes the two state layouts and provides the static fixtures, helper
stubs and interpreter interface. This comparison covers both rebuilt
functions through return and their cleanup code. The two FDEs are distinct.
No other functions or copies are counted.

## Reproduce

From the root with hydrated artifacts, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 (59807616e) on x86-64 Linux, use two new
directories under work. The probe uses the vendored tikv-jemallocator
0.6.0 and the checked-in lock. check.sh contains the full Cargo flags
including the target triple, offline release build and saved ThinLTO
objects. The release profile enables overflow checks and 256 codegen units.
Neither the probe executable nor the captured executable is launched.

```sh
p=research/work-items/RE-004-node115-spot-twap-compiled
bash "$p/check.sh" i11/first
bash "$p/check.sh" i11/second
python3 -B research/work-items/RE-004-node115-spot-twap-view-units/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

All addresses below are ELF VAs. The authenticated .eh_frame records,
function sections and symbol sizes delimit the comparisons. The earlier
packet's static_checks rechecks the direct call sites, constants, panic
locations and GOT slots during each build comparison.

| View | Target interval | Target / rebuilt bytes | Raw equal positions | Decoded instructions per body | Branches | References |
|---|---|---:|---:|---:|---:|---:|
| Trigger | [0x2a80cb0, 0x2a8113f) | 1167 / 1173 | 216 | 255 | 21 | 32 |
| Running | [0x2a81550, 0x2a81a68) | 1304 / 1310 | 374 | 275 | 26 | 38 |

The trigger calls are at 0x229ce84, 0x2c2f4f7, 0x2d32c5f and 0x2d36e42.
The running calls are at 0x229c9a6, 0x2c2f39d, 0x2d2e2d4, 0x2d30479 and
0x2d32c50. The caller at 0x2d32af0 uses both. Each receives the result
address in rdi, the state in rsi and spot metadata in rdx.

Observed differences that matter to reconstruction:

- Both outputs contain the owned key at +16 and a tag at +0. The trigger
  path checks the decimal subtraction even for a zero limit because the
  trigger price needs it. The running path skips that check when the
  limit is absent. At +8 the latter then stores the rounded milliseconds
  left in xmm0. This is observable in these builds even though the option
  payload is inactive. It is no Rust language guarantee.
- The running output leaves +40..+47 untouched, writes 2 at +48 and
  divides executed notional by 100000000. Both paths copy 20 user bytes
  to +96. The three output flag bytes at +116 follow input order 2,0,1.
  Both copies of the 256-entry divisor table match the compiled constant
  across 2048 bytes. The model generates powers by repeated multiplication.
- After the key is obtained, token unwrap and subtraction panic have
  cleanup edges. Pair bounds and allocation errors do not enter that pad.
  Target and source LSDAs give the same five intervals when indexed by
  instruction. The two protected ranges enter instruction 246 for trigger
  and 266 for running (zero-based). Both pads skip deallocation for zero
  capacity, otherwise call through 0x64df4a0 to 0x635de30 before resuming
  at 0x63f0a50. The CFI advance to the first pop increases by six in each
  object. The rest of the FDE instruction stream matches. The personality
  reference in the CIE is excluded from byte equality.

## Implementation and comparison

The name, side and time roles are inferred. The Rust probe represents
the owned UTF-8 key as bytes and uses a separate module for the default
name. A direct String return in the initial single-module trial emitted
a combined copy of the header and an immediate for the default name
(1157 and 1306 bytes). Returning the formatted bytes and separating the
literal gives individual header loads, two PC-relative literal reads and
the full target instruction counts. The two clean builds agree on every
record in [comparison.json](comparison.json).

The raw counts use equal offsets up to the shorter length without masks.
The diagnostic comparison separately checks opcode and operand roles,
branch destinations by instruction index and a fixed translation of stack
regions. All 46 and 49 explicit stack accesses are checked. Ten accesses
per function explain the entire six-byte excess. Six displacements grow
from one byte to four and four shrink from four to one. In both bodies
the four shorter instructions address the format return temporary. For
example, at 0x2a80e15 and 0x2a816be the target forms rsp+128 and rsp+144
where the compiler uses rsp+88 and rsp+104. In the running
body, compiler instructions 193..195 perform the integer multiply before
the independent SSE conversion in 196..202. The target orders those
groups the other way around. The comparator rejects branches into the
reordered group. Neither translation nor scheduling earns byte credit.

All 70 reference records include object offsets, symbols, relocation
types and addends, along with target sites and destinations. The checker
compares data bytes, distinguishes the diagnostic locations and verifies
the GOT roles. For replay alone it resolves PC-relative operands in a
transient interpreter input using the checked bindings. The saved object
hashes and raw comparisons precede this step.

The interpreter compares all 120 output bytes and eight adjacent canary
bytes on success, including padding, string headers and inactive payloads.
It checks the key text, calls, panic reasons and bounds arguments. Each
path has 780 successful fixtures. There are 272 pair failures, 160 token
failures, 84 subtraction failures and two allocation failures. The two
sides agree on all 2078 cases. Twenty one-byte behavior changes in the
rebuilt instructions each change a case. A stack displacement, branch
destination and relocation operand are separately corrupted and rejected
for each body. See [offline.log](offline.log) for the observed run.

## Limits

Two unmatched extents, zero raw-equal or relocation-qualified functions.
No registry, denominator or gate change. The interpreter reaches 244/255
and 264/275 instructions on each side. Cleanup and post-panic instructions
are compared statically. The lookup at 0x3c087b0, formatting at 0x141e3a0
and its callbacks, allocator and panic routines remain external boundaries.
The probe lookup only preserves a call boundary. Static replay injects
lookup results and interprets the #115 round helper. Synthetic indices
and arbitrary byte fixtures constrain machine behavior only. No Rust
validity claim is made for those inputs. The three panic locations have
different source coordinates. The full metadata layout, helper bodies,
personality binding, final relocations and whole-ELF identity remain
open. There are no local vtable references. Next isolate the allocation
of the format return slot (trigger rsp+128 versus object rsp+88) across
the name helper's codegen boundary.
