# RE-012 | IP RateBuckets constructor at 0x4784130: partial rebuild (1,505 of 1,559 bytes)

Component `transport` (net_utils rate limiter), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only. Nothing is executed.

**Status: partial. No byte window is registered.** The rebuilt function has the
same size (1,559 bytes) and instruction count (294). Paired in order, 284 of 294
instructions (1,505 bytes) are equal outside relocation fields. The other ten are
one TLS offset and one reordering of nine instructions (see below).

## Observed in the ELF (0x4784130..0x4784747)

- The only reference is the data slot 0x64e7360. Arguments: rdi = result (0x200
  bytes), rsi = interval in seconds, rdx = the name `String` passed by pointer.
- Calls in order: `format_inner` with template 0x439049 (`rate_limited_ips/{}`,
  the name formatted with the `String` formatter 0x4782240, argument pointer = the
  name itself); GOT 0x64e0f98 = 0x1546700 (DailyLiner open, `&str` only); GOT
  0x64e0fa0 = 0x1546000 (into hourly, liner by pointer); free of the path string;
  0xb0-byte move of the liner; two inlined `RandomState::new` (std `KEYS`, lazy init
  0x4772e50); the lazy static behind GOT 0x64e0918 (= 0x64f06c0, once word at
  +0x50, `Once::call` with ignore_poison = 1 and a closure holding only the static
  address); `format_inner` with template 0x43ec01 and arguments (static +0x18 with
  the `String` formatter, `&""` at 0x453aa0, `&"ip_rate_limiter_alert_config"` at
  0x6497658, both with formatter 0x47735c0); 0x477dea0 with one 32-byte argument
  (the path and a byte 1 at +0x18) and the Location 0x6497640; two more
  `RandomState::new`; then the stores into the result.
- Window: `min(seconds, 0x2a300) * 1000` and `0x757b12c00 / that`, with no zero test
  before `div` at 0x4784437. The exempt callback stored at +0x168 is 0x4783530
  (`xor eax,eax; ret`). Word +0 (the alert option) is stored as 0.
- The result stores (0x4784455..0x478457f) go in the order usage +0x128, window
  +0x158, exempt +0x168, over-multiplier +0x170, name +0x10, source +0x28, rejected
  +0x1a0, observer +0x78 (memcpy 0xb0), alert +0, alerts +0x1d0. The offsets are the
  ones of [the charge packet](../RE-012-node115-rate-charge/README.md).
- Cleanup tests the observer niche (i64::MIN in word 0, 0x4784644) and calls
  0x4783970, the registered drop of the rolling writer, for the bare liner.

## Rebuild

[src/main.rs](src/main.rs) declares the owner with the default layout in the #115
store order and checks every field offset with `offset_of!` at compile time. The
observer is the repository `DailyLiner`, the source the repository
`TrackedMultiplier`. [report/](report) holds what #115 reaches through the GOT
(DailyLiner open and into-hourly wrappers, the settings `LazyLock`) and the window
type. Inferences that the build supports (not proved otherwise):

- The rustc field-ordering rule (largest niches first, then declaration order)
  gives the observed offsets only if the window has a niche, so its interval is a
  `NonZeroU64` here. That also fits the missing zero test.
- The observer is built in a helper that formats `*name` and returns the liner,
  then wrapped in `Some` (the free comes before the 0xb0 move); the alert-config
  path is built in its own helper; the home string lives in a `LazyLock` (its
  `force` inlines, `OnceLock::initialize` does not).

Build devices (not recovered code): `company()` owns a bare `DailyLiner` so its
drop stays out of line; `company_open()` is a second caller of the tracker open so
the Location stays an argument; `Store`, the `report` bodies and `open_tracker`
are boundary stand-ins and are not compared. `codegen-units = 4` (3 to 16 give
the same bytes; 1 and 2 inline the callees).

`bash research/work-items/RE-012-node115-rate-buckets-new/build.sh OUT` builds and
runs [compare.py](compare.py) (objdump, coarse masking) and [bytecmp.py](bytecmp.py)
(capstone; masks only RIP-relative disp32 and call/jump rel fields). Result
([offline.log](offline.log)):

```
rebuilt 1559 bytes 294 instructions; target 1559 bytes 294 instructions
pairwise equal instructions outside relocation fields: 284 of 294 (1505 of 1559 bytes)
+0x0c0 rebuilt mov r13, 0xffffffffffffffe8                  | #115 mov r13, 0xfffffffffffffbb0
+0x2e4 rebuilt lea rax, [r15 + 1]                           | #115 cmp rbx, 0x2a300
...    (the same nine instructions in another order)
+0x30e rebuilt div rcx                                      | #115 mov qword ptr fs:[r13], rdx
```

## IR localization (2026-12-24)

[trials/ir.py](trials/ir.py) lowers the IR rustc emits for this probe with the toolchain llc
(LLVM 22.1.2). As emitted it gives the same 284 of 294. Moving only the last std `KEYS`
increment (its `add` and `store`) after the window `udiv` in that IR gives 293 of 294; the one
left is the TLS slot, which is unrelocated in an object file ([trials/offline.log](trials/offline.log)).
So the whole remaining difference is where the window computation sits: in the node it is at the
start of the block after the fourth `RandomState::new` lazy-init test, in the probe after that
increment. Which source shape gives the node placement is open.

## Unknowns and next step

- +0x0c0 is the thread-pointer offset of std `KEYS`, fixed by the TLS layout of
  the whole linked binary. It is a link-time value, not a source difference.
- #115 computes the window before storing the last `KEYS` increment; the rebuild
  stores first. offline.log lists the negative trials (window position, arithmetic
  form, map constructor, codegen units, window in another crate). Next: the
  codegen-unit simulator (RE-012-node115-tcp-write-polls/cgusim.py) and the real
  owner type of the window.
- The helper names, `Settings` beyond its home string, and the bodies behind the
  GOT calls are not recovered here.
