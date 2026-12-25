# RE-012-node115-ip-semaphore-constructor-validation: do the IpSemaphore constructor records hold against #115 bytes?

- Component ID: transport (issue #3911, task RE-012)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: subject
  [RE-012-node115-ip-semaphore-constructor](../RE-012-node115-ip-semaphore-constructor/README.md)
  as committed in `88a0a656d2` and still current (`rebuilt.hex` SHA-256
  `168e4354d55cae92bf319a409c1808453ec52c2538988ee52e6ae3468b5e1d05`, `records.json`
  `189ef8299fce64c91a30e43f242688bcf1764ca4df017e8b53cd684770d63acd`), and the
  `rebuilt.hex` of `e122cba201`, kept here byte for byte as `e122cba201-rebuilt.hex`
  (`783b1b5c20608d3bbdb94d50eab9cdb12d847bf1065a71c90f9a16000f486263`; reproduce with
  `git show e122cba201:research/work-items/RE-012-node115-ip-semaphore-constructor/rebuilt.hex`).
  Validation written on `main` at `b02749941f` and rechecked at `bbe6537039`.
- Claim status: observation (byte comparison, field resolution, identity facts,
  interpretation); inference (the format-template encoding and the formatter stub);
  unresolved items are listed at the end.
- Scope included: the eight records of the subject (FDEs `0x47710e0`, `0x4771660`,
  `0x476fee0`, `0x4770550`, `0x4770730`, `0x47702e0`, `0x4770f40`, `0x4770650`), their 85
  relocation fields and 39 resolved targets, the registered windows over the eight
  extents, the `e122cba201` residual of `Pool::new`, and the compute closure `0x4771660`
  with its `call_once` shim `0x476fee0`. Excluded: the bodies of `format_inner`
  `0x141e3a0`, the observer constructor `0x1548bb0` and `str` padding `0x167fa70`
  (stubbed or only identified), any interpretation of `Pool::new`, whole-ELF identity.

Nothing is imported from the subject packet or its `check.py`/`variants.py`; `verify.py`
reads the subject's two data files under the SHA-256 pins above and the binary only.

## Reproduce

```sh
v=research/work-items/RE-012-node115-ip-semaphore-constructor-validation
python3 $v/verify.py          # re-derives comparison.tsv, facts.tsv, vectors.tsv, controls.tsv (~4 s)
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml \
  --features tokio-permits --lib ip_semaphore::profile      # output kept in rust-profile.log
(cd $v && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the four tables. Python 3 with capstone and
`tools/x86_115.py`; the windows registry is read with `tools/byte_progress.load_registry`.

## Evidence

### Part A: the eight records

Every record is an exact #115 `.eh_frame` FDE, its target bytes hash to the recorded
`target_body_sha256`, and its `rebuilt.hex` line hashes to `source_body_sha256` at the
recorded cumulative offset. Recomputed against #115 (`comparison.tsv`, `record` rows):

| FDE | Bytes | Raw equal | Fields | Non-relocation equal | Credit |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x47710e0` Pool::new | 1,402 | 1,244 | 40 | 1,242 / 1,242 | yes |
| `0x4771660` compute closure | 239 | 199 | 10 | 199 / 199 | yes |
| `0x476fee0` call_once shim | 99 | 85 | 4 | 83 / 83 | yes |
| `0x4770550` capture drop | 21 | 17 | 1 | 17 / 17 | yes |
| `0x4770730` Registry drop | 109 | 89 | 5 | 89 / 89 | yes |
| `0x47702e0` Mutex<Registry> drop | 112 | 93 | 5 | 92 / 92 | yes |
| `0x4770f40` acquisition | 409 | 363 | 12 | 361 / 361 | yes |
| `0x4770650` observer drop | 144 | 118 | 8 | 112 / 112 | no |

These equal the records' `comparison` blocks (including both difference-offset lists)
and the `summary` (7 credited records, 2,391 B, 2,090 raw-equal, 2,083/2,083). Every
rebuilt relocation field is zero.

Fields (`field` rows): each of the 85 fields is the last four bytes of a #115
instruction. 43 `call [rip+slot]` and 3 `jmp [rip+slot]` and 1 `mov [rip+slot]`
(kind 9, addend -4) resolve through `.got` RELATIVE values, or for `memcpy` (slot
`0x64df508`) through its GLOB_DAT name; 18 `call rel32` and 3 `jmp rel32` (kind 4) and
13 `lea`, 2 `movsd`, 2 `movups` (kind 2) resolve as S = P + field - A. The one addend
+12 field is `movups` at `0x4771390` (Pool::new +691): it reads `0x64965b8`, the second
half of the 32-byte empty table `0x64965a8`, which the binding names. Every resolved
address equals the binding's `target`, each named symbol resolves to one #115 address
and different symbols to different addresses.

Targets (`target` rows, 39): 25 code targets are exact FDE starts (sizes recorded),
`_Unwind_Resume` is the `.plt` stub `jmp [0x64ee178]` with JUMP_SLOT `_Unwind_Resume`,
`memcpy` is a GLOB_DAT slot. Data: templates `{}_ip_semaphore` (`0x43be6f`),
`profiled_mutex/{}/acquire_all` (`0x438af2`), `profiled_mutex/{}/compute/{}`
(`0x44c834`) and `a semaphore may not have more than MAX_PERMITS permits ({})`
(`0x44080e`); f64 1.0 (`0x4592b0`); u64 `0x1fffffffffffffff` (`0x459b18`, usize::MAX >> 3);
`net_utils/src/ip_semaphore.rs` (`0x432e0f`); Locations `ip_semaphore.rs:28:35`
(`0x6496560`), `:37:51` (`0x6496548`) and tokio `batch_semaphore.rs:141:9`
(`0x64c5c68`); the closure vtable `0x6496578` (drop `0x4770550`, size 24, align 8,
call_once `0x476fee0`, call_mut and call `0x4771660`); the empty table `0x64965a8`
(ctrl `0x450150` = 16 x `0xff`, three zero words).

### Part A: the e122cba201 residual

Against `e122cba201`'s Pool::new, #115 gives 1,196 raw-equal bytes and 1,194 of 1,242
non-relocation bytes, the numbers that commit recorded. The instruction boundaries are
the same. All 48 differing bytes lie in 24 RSP disp32 fields (`history exchanged`
rows), each moved by exactly 0x260 between `[0x140, 0x3a0)` and `[0x3a0, 0x600)`
(23 times `0x140..0x150` <-> `0x3a0..0x3b0`, once `0x39c` -> `0x5fc`). Writing those 24
#115 displacements into the `e122cba201` bytes gives the `88a0a656d2` rebuild byte for
byte, 1,242/1,242.

Refinement of the subject's wording ("the two 0x260-byte regions ... were exchanged"):
17 other RSP disp32 fields inside those ranges are equal in both builds (`history kept`
rows): `lea rsp+0x3a0` at `0x477136e` and the 0x70-byte temporary at
`rsp+0x140..0x1b0` (`0x47713bf..0x4771492`). The exchange is therefore of the two
observer slots during their live ranges, not of the stack regions as a whole. The
24-field count and the 48 bytes are confirmed.

### Part A: registered windows

Every record has an exact-extent window (`window` rows):

| FDE | Window | Evidence | Source |
| --- | --- | --- | --- |
| `0x47710e0` | `node115-fp-ip-47710e0` | [pool placement](../RE-012-node115-pool-live-rebuild/placement.json) | `placed.hex`@0, raw-equal |
| `0x4771660` | `node115-fp-ip-4771660` | `RE-012-i3911-transport-fp-bound-relocations` | `placed.bin`@4665, raw-equal to #115 |
| `0x476fee0` | `node115-fp-ip-476fee0` | same | `placed.bin`@4904, raw-equal |
| `0x4770550` | `node115-json-allocator-cleanups-4770550` (foundation) | `RE-002-node115-json-allocator-cleanups-link` | `linked-code.bin`@2089, raw-equal |
| `0x4770730` | `node115-fp-ip-4770730` | `RE-012-i3911-transport-fp-bound-relocations` | `placed.bin`@5003, raw-equal |
| `0x47702e0` | `node115-fp-ip-47702e0` | same | `placed.bin`@5112, raw-equal |
| `0x4770f40` | `node115-fp-ip-4770f40` | `RE-012-i3911-transport-fp-relocations` | `placed.bin`@3436, raw-equal |
| `0x4770650` | `node115-foundation-bucket-run-4770650` (foundation) | `RE-002-node115-hashbrown-timing-growth-link` | `linked-code.bin`@3972, raw-equal |

So the earlier note that no window starts at `0x47710e0` or `0x4770f40` is obsolete:
`88a0a656d2` registered the constructor, and `0x4770f40` is covered by a placed
build. The constructor now retains this subject in `prior_candidate`.
The [placement replay](../RE-012-node115-pool-live-rebuild/README.md) resolves
its 40 fields with the constructor withheld. The subject and the historical
`e122cba201` comparison above remain unplaced.

### Part B: the compute closure

`0x4771660` (Fn::call; `call_mut` is the same body) receives the result pointer in
RDI, the captured name String in RSI and the action String in RDX. It builds the
argument pair `(name, String Display 0x476f480)`, `(action, 0x476f480)` at
`rsp+0x18`, calls `format_inner` (slot `0x64df6e8`) with template `0x44c834`, calls
the observer constructor (slot `0x64e1020` -> `0x1548bb0`) with RDI = result,
ESI = 0, RDX:RCX = the formatted name's pointer and length and xmm0 = 1.0 from
`0x4592b0`, then stores 1 at +0, `0x3fe0000000000000` (0.5) at +8 and 1
at +0x25c, frees the formatted String (if its capacity is non-zero) and the action
String (if non-zero) through `sdallocx` (slot `0x64df4a0` -> `0x635de30`, flags 0), and
returns the result pointer. The shim `0x476fee0` copies the action to its frame,
calls the body and then frees the captured name. `facts.tsv` holds these
instructions, the three slots, both Display adapters (`[rdi+8]`/`[rdi+0x10]` for
String, `[rdi]`/`[rdi+8]` for `&str`, both tail-jumping through `0x64df720` to
`0x167fa70`) and the decoded template.

`vectors.tsv`: 10 interpreted runs, five through each entry, with the name
`gossip_rpc_reserved_parent_ip_semaphore` and the actions `""`, `"α/β"`,
`"a\0b"` (the three of the Rust test) and `try_acquire_owned`, plus an empty
capacity-0 name. Each row records the rendered name, the constructor arguments, the
result words, whether the rest of the 0x260-byte result is untouched, the return
value and the ordered calls. All 10 equal the restatement of `Profile::compute` in
`src/net-utils/src/ip_semaphore/profile.rs`: `Observer::new(false,
&format!("profiled_mutex/{name}/compute/{action}"), 1.0).sampled(0.5)`, which puts
`Some(0.5)` at offset 0 and sets `scaled` at 0x25c (offsets asserted in
`observer.rs`), the formatted name and the action dropped on return, and the captured
name dropped by `call_once` only. `rust-profile.log` is the offline run of that crate's
two `ip_semaphore::profile` tests with `--features tokio-permits`.

Stubs (models, not interpretation): `format_inner` decodes the #115 template bytes
(a literal run is a length byte 0x01..0x7f and its bytes, 0xc0 takes the next
argument, 0x00 ends; the four templates above all decode this way), requires each
argument's formatter to be `0x476f480`, renders the String bytes and returns a
String with capacity length + 3; the observer constructor fills the result with a
fixed pattern and records its arguments; `sdallocx` records (pointer, size, flags).

### Part C: controls

`controls.tsv`: nine byte patches of the closure and shim change rows: the 0.5 constant
(10/10), the +0x25c flag (10/10), the +0 tag (10/10), `xor esi, esi` -> `mov esi, esi`
(10/10), the template pointer moved to `0x438af2` (10/10), the threshold load moved by
8 (10/10), the two `je` tests of the closure's frees (10/10 each) and the shim's free of
the captured name (5/10, the `call_once` rows). Six corruptions of the subject's data
are refused: one byte flipped in Pool::new outside every field (digest updated, so the
comparison itself fails: 1,243 raw, 1,241 non-relocation), the `LockId::new` binding
moved by 1, a closure field shifted by one byte, the shim's last field dropped, kind 2
on a GOT `jmp`, and a raw-equal count raised by one.

## Results and limitations

| Metric | Value |
| --- | --- |
| Records recomputed equal to their claims | 8 / 8 |
| Relocation fields resolved and bound as recorded | 85 / 85 |
| Distinct targets with an identity fact | 39 / 39 |
| e122cba201 differing bytes inside exchanged RSP fields | 48 / 48 (24 fields) |
| Records with an exact registered window | 8 / 8 |
| Closure runs equal to the profile.rs restatement | 10 / 10 |
| Byte-patch controls changing rows | 9 / 9 |
| Record corruptions refused | 6 / 6 |

The carried claims of `e122cba201` (Pool::new 1,196 raw, 1,194/1,242, not
relocation-qualified; the other six records as listed) hold for that commit; the
current constructor record (`88a0a656d2`) is relocation-qualified, 1,242/1,242, and
its window is registered. No progress gate is requested.

Unresolved:

- The template encoding is inferred from four templates and the formatter is a stub;
  `format_inner` `0x141e3a0`, `str` padding `0x167fa70` and the observer constructor
  `0x1548bb0` (#3906) are not interpreted, so the rendered name rests on the stub.
- The `0x47710e0` window masks 40 fields; their destinations are checked here, but
  the data behind `0x6496578` and `0x64965a8` is compared only through the facts
  above, not against a rebuilt data section.
- The closure is run with single-allocation Strings; panics and unwinding
  (`_Unwind_Resume`, `panic_in_cleanup`) are not exercised.

Next question: does the `0x47710e0` window's evidence hold under an interpretation
of Pool::new itself (allocation sizes, the stores into the 0x320-byte result and the
unwind drops), with `0x1548bb0`, `0x154c700` and `0x141e3a0` stubbed?
