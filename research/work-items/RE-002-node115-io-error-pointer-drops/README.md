# Result drops that pass io::Error by pointer in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #11390.

## Result

48 complete FDEs, 3,303 bytes, match outside their relocation fields; 2,617 bytes are raw-equal.
All are drop_in_place::<Result<T, rmp_serde::decode::Error>>: 45 of 68 bytes, one each of 73, 83 and 87 bytes.
Each was registered before as an unmatched same-extent candidate (node115-i3929-hse-* and hse2-*); these windows
supersede those rows (both packets' tests allow superseded unmatched records). No new extent is claimed.

## What decided the match

The earlier candidates differed in one instruction. #115 passes the address of the error:
`add rdi, 0x10; jmp drop_in_place::<io::Error>`. The earlier harnesses loaded the value instead:
`mov rdi, [rdi+0x10]`. At opt-level 3, LLVM argument promotion rewrites the internal
drop_in_place::<io::Error> to take the value when every use is a direct call. In #115 the drops jump to a
209-byte io::Error drop that keeps its pointer argument (for example 0x3025e80); the argument-promoted form is 206 bytes.

The probe keeps the address of drop_in_place::<io::Error> (`keep_io_drop` in iolib/src/lib.rs).
With one codegen unit the Result drops then pass the pointer. offline.log shows the operand with and without it,
and at sixteen units, where the value is still passed. The kept address is a build device. Why #115 does not promote
(an address use, a vtable, or another unit layout) is not established.

## Limits

- T is a layout-equivalent stand-in (WireA, Vd32, Vec<u64>, VecDeque<String>). The node's T types are not identified;
  for 0x3001780 the caller decodes alt_state_decode::exch::Annotation. Relocation fields are masked; the drops of T
  and the io::Error drop they reach are not compared here.
- 69 more partial windows with the same operand difference remain (e.g. the 66-byte family at 0x3000d60, whose Ok type
  has a four-byte tag with niche value 2). They need other Ok types.
- Component and dependency follow the superseded rows (foundation, rust-core). rmp-serde is MIT. The probe and tools are MIT.
  No component gate changes.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in Cargo.lock. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-io-error-pointer-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_io_error_pointer_drops_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```
