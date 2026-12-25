# RE-010 #3924: cdeposit wrapper with a class gate and two per-period limits

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Two complete FDEs, 1,738 bytes, first-party (`action-dispatch`). Both are newly registered.

| Copy | FDE (end exclusive) | Bytes | Inner request | Callers |
|---|---|---:|---|---|
| recording | 0x55fbc70..0x55fbfd5 | 869 | 0x5597270 | recording wrappers 62/91 (cdeposit) 0x5505970, 0x5514d40; second timed router 0x55faa80 |
| timed | 0x55fbfe0..0x55fc345 | 869 | 0x55976a0 | timed wrappers 62/91 (cdeposit) 0x54f3d20, 0x54fb8d0; timed router 0x55f99b0 |

The two bodies differ only in callees, branch displacements and the state offsets of the account map,
the counter map and two totals (0x14d8 / 0x1520 / 0x1618 / 0x1620 in the recording layout, 0xb70
less in the timed layout). The copies are built from one source with `--cfg recording` or
`--cfg timed`.

## What the code shows (observed)

- If the byte at 0x80 is clear, the reply is error 0x10a. Otherwise that error value is built and
  dropped (call 0x5630000) before anything else; the word at 0x88 is read first.
- The account class (byte 0x3c of the account map entry, or of the lazily initialised default at
  0x64fd9b0) decides the path, with the same rule as `RE-010-node115-class-gated-wrappers`: class 4
  passes when byte 0x7b8 equals 1, classes below 3 pass, class 3 passes when bit 0 of byte 0x7b9 is set.
  A passing account goes straight to the inner request.
- Otherwise the user's counter entry (map at 0x9b0+, `entry` 0x4ef46d0, `or_default` 0x582c0a0)
  gets two `PeriodCounter::record` calls (GOT slot 0x64e5130, 0x420bdc0) with the time at 0x60 and the
  (period, limit) pairs at 0x728/0x730 and 0x738/0x740. When both report over limit the reply is
  error 0x186. Otherwise the entry's word at 0x30 and the state total at 0xaa8+ are raised (saturating),
  a begin hook runs (0x5588f30 / 0x5588d90) with the word from 0x88, a zeroed 24-byte out value and
  "class == 4", the inner request runs, and then class 4 calls an end hook (0x55883a0 / 0x5588670)
  while other classes raise the total at 0xab0+ and the entry's word at 0x38 (second entry look-up).
- The landing pad drops the inner reply unless its tag is 0x1a2.

## Inferences (from the matching source, not from names)

- The node reads the bytes at 0x7b8 and 0x7b9 without bool range information (`cmp byte, 1` and
  `test byte, 1`). With `bool` fields rustc 1.95 emits `trunc nuw` and the compiler tests
  `cmp byte, 0`, which is the only difference left with bool fields. The source therefore types them
  as `u8`. The class-gated wrappers read the same bytes as bool; why this function differs is unknown.
- The 0x10a check is `(!enabled).then_some(Error).map_or(Ok(()), Err)?`: that form keeps both the
  early read of 0x88 and the drop of the unused error. `ok_or` forms copy the whole error.
- The admission step is an inlined helper so that its time copy dies before the second entry
  look-up, which then reuses that stack slot. The indexmap entry is 48 bytes, the begin hook's out
  value 24 bytes (an `Option<(u64, u64)>` here; only its first word is written).

## Unknowns

- Names: `deposit`, `begin`, `end`, `admit`, the field names and the class names are chosen here.
- The bodies of the inner requests and the two hooks; the map key and value types beyond the
  offsets used; the meaning of the word at 0x88 and of the two counters.

## What is compared

- Text: with each of the 18 operands set to its stated address, all 869 bytes of each FDE equal the
  node. Direct callees must be FDE starts; GOT slots are checked by content; the `once.rs` 219:20
  location and the closure table at 0x64aa698 are decoded and compared.
- CIE, CFI and the LSDA equal the node.
- Each copy is compiled on its own and compared only with its own build, so a callee symbol stands
  for one address per build. The other layout's build does not fit (test `test_layouts_differ`).
- Callee bodies are stand-ins that keep the call boundary. The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies (harness of
`RE-010-node115-end-block-caller`).

```sh
p=research/work-items/RE-010-i3924-cdeposit-rate-gate
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_cdeposit_rate_gate_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
