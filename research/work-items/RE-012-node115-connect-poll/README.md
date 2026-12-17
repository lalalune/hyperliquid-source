# RE-012 | TcpClient connect poll 0x5ab2680: closer extent (partial)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, issue #3911. This packet **narrows** the
`Client::connect` future poll at `0x5ab2680` (2,009 bytes). It does not
match it, and no bytes are credited. The registry window
`node115-fp-tcp-client-5ab2680` stays `extent-mismatch` and now points at
the 2,066-byte rebuild of this packet in place of the 1,602-byte
[client-deadlines](../RE-012-node115-client-deadlines/README.md) extent.

## Observations (from [check.py](check.py), see [offline.log](offline.log))

Normalized comparison: objdump Intel syntax, RIP displacements and
branch/call targets replaced. "Equal" counts lines in common
subsequences of the two instruction lists.

| Body | Bytes | Instructions | Frame | Calls | Equal lines | Differing lines |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| native 0x5ab2680 | 2,009 | 399 | `sub rsp,0x8f8` | 53 | - | - |
| prior registered rebuild | 1,602 | 324 | `sub rsp,0xae8` | 43 | 175 | 453 |
| this rebuild | 2,066 | 407 | `sub rsp,0x8f8` | 53 | 359 | 88 |

Both fresh builds (`work/tp/cp1`, `work/tp/cp2`) produce the same
rebuilt body (sha256 in [records.json](records.json)).

Three changes produce the closer body:

1. **One driver codegen unit.** With 24 units (prior extent), `tokio::time::timeout`
   and `Timeout::poll` stay out of line. Native inlines both: it polls the
   socket connector `0x5ab3b90` and the Tokio delay `0x5ce94c0` (slot
   `0x64e1358`) directly. With `-Ccodegen-units=1` on the driver both inline
   and the connector stays outlined because the driver also roots `dial`
   and `bridge`, which call it as well.
2. **`deadline::connect` binds the measure future before awaiting it.**
   Native builds the 0x270-byte measure image once at `rsp+0x5a0` and copies it
   once to state +0x138. `measure(..).await?.0` added a second 0x270
   copy and a 0x9f8 frame. `let measured = measure(..); measured.await?.0`
   gives the native 0x8f8 frame and single copy.
3. **`Client::connect` binds the stream before the assignment.** Native frees
   the formatted connect label (`0x5ab2c0e`) before dropping the
   old stream (`0x5a50650`). `self.stream = Some(expr.await?)` freed it after.

The driver also roots a second `anyhow!` format caller. Native
`0x5aa9050` (`anyhow::__private::format_err`, 58 bytes) takes the template
and argument pointers. In a driver with a single template, LLVM specialized
it to one argument and the call site changed.

## Remaining differences (88 lines)

- After writing the `measure` arguments to state (+0x3a8 label, +0x3b8 seconds,
  +0x3cb mode), native reloads them from memory. Its resume arm for inner state 0
  (`[rbx+0x3ca]`) jumps there. The rebuild keeps them in registers (constant
  mode `xor ebp,ebp`) and gives that arm its own load block.
- On expiry native joins the common tail (copy 0x88 result, set +0x3c9, +0x3ca and +0x3d0,
  `cmp r14d,2; jae`). The rebuild threads the expiry tag directly to the
  error exit (`jne`), which reorders the label free and the block layout.
- `fs:` TLS offsets (`r14 = -0x1130` vs `-0xb10`) are link-time values.

Several `measure` shapes, `?` versus `match`, `map` or `let else`, and
`and_then` or `match` in the wrapper, did not reproduce the native join. Their
outputs are not retained here, and the source keeps the `?` form.
**Unknown:** the source shape or compiler setting that keeps the join.

## Inferences and limits

The mode-byte name and the codegen-unit explanation are inferences from
the generated code. The original crate graph and CGU partitioning
are unknown. The source change preserves behaviour: the net-utils all-feature
tests pass, and the [chunk-write](../RE-012-node115-chunk-write/README.md)
replay still reproduces its records and bytes with this source
([offline.log](offline.log)). The pre-change sources are retained as
[deadline-before-connect.txt](deadline-before-connect.txt) and
[client-before-connect.txt](client-before-connect.txt).

## Reproduce

    p=research/work-items/RE-012-node115-connect-poll
    for t in work/tp/cp1 work/tp/cp2; do
      CARGO_TARGET_DIR=$t cargo +1.95.0 rustc --manifest-path $p/Cargo.toml \
        --offline --locked --release -- -Ccodegen-units=1
      python3 -B $p/check.py $t
    done
    (cd $p && sha256sum -c MANIFEST.sha256)

The node artifact was read statically. No captured program or network
service was run.
