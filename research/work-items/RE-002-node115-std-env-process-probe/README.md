# Std environment, process and glibc start-up functions in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Nine complete FDEs, 2,109 bytes, match published library code outside their relocation fields. 1,931 bytes
are raw-equal.
Only 0x162aed0 (52 bytes) is registered from this packet. The other eight were registered by other
packets first and earn no new credit here.

| Start | Bytes | Function | Compiled body from |
|---|---:|---|---|
| 0x162aed0 | 52 | accessor of a lazily built std thread_local | ThinLTO probe |
| 0x5c72e30 | 14 | drop of Option<ChildStdin> | published libstd object |
| 0x5c731e0 | 15 | drop of Result<usize, io::Error> | published libstd object |
| 0x5c81a80 | 377 | closure of std::sys::env::unix::setenv | ThinLTO probe |
| 0x5c9faa0 | 720 | std::sys::env::unix::setenv | ThinLTO probe |
| 0x5ca6250 | 280 | Debug of std::process::ExitStatus | ThinLTO probe |
| 0x5ca6880 | 617 | Debug of a reference to the unix ExitStatus | ThinLTO probe |
| 0x63f09d0 | 18 | atexit | libc_nonshared.a |
| 0x63f09f0 | 16 | pthread_atfork | libc_nonshared.a |

## Method and limits

The probe only calls public std functions: set_var, ExitStatus and Output Debug, Command, and a thread_local.
[census.py](census.py) compares the named compiled functions. Extents are complete FDEs and lengths are equal.
Every byte outside the four-byte relocation fields is equal.

- Relocation fields are masked. Four short bodies have a further check, that one field leads to the expected
  routine in #115: close, the io::Error drop at 0x5c74b90, __cxa_atexit, and __register_atfork.
- The drop of Option<ChildStdin> has the same body as those of Option<ChildStdout> and Option<ChildStderr>.
  #115 has one copy. The symbol is the one found in the published object.
- The value behind the thread_local at 0x162aed0 is not identified. The probe uses a hash table.
- The probe has the four codegen-unit counts of the other probes. The records use the build with 16.
- No component gate changes. The probe and tools are MIT. std is MIT OR Apache-2.0. The glibc stubs are LGPL-2.1.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0, Ubuntu libc6-dev 2.39-0ubuntu8.8. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-std-env-process-probe
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_std_env_process_probe_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

Results are in [offline.log](offline.log).
