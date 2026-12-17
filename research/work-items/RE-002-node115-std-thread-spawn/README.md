# std::thread::spawn for a one-word closure in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The complete FDE at 0x4e391b0, 161 bytes, matches outside its relocation fields. 131 bytes are raw-equal.

It is std::thread::spawn for a closure of one word: a default Builder, a call of spawn_unchecked, and
expect("failed to spawn thread"). In #115 it calls the spawn_unchecked copy at 0x5613a70, which is
registered by another packet, and it is called once, from 0x5a64aa0.

## Method and limits

The probe calls std::thread::spawn from a function that takes the captured word as its argument. It calls
that function twice and takes its address, so it stays out of line with the ordinary calling convention.
[census.py](census.py) uses the comparison of RE-002-node115-std-env-process-probe. Extent is a complete
FDE and the lengths are equal. Every byte outside the four-byte relocation fields is equal. One relocation
field is also checked in #115: it must call 0x5613a70.

- The compiled function is the probe wrapper with std::thread::spawn inlined into it. #115 has the same body.
  Whether that body is a std::thread::spawn instance or a node function with spawn inlined is not decided
  by the bytes. It is registered as std code because every instruction comes from std::thread::spawn.
- The closure and its result are stand-ins of the same size. The thread body that #115 starts is not named.
- Scratch builds, summarized in offline.log and not replayed by build.sh: with a constant argument the
  word is stored as an immediate (162 bytes), and without the address taken the result pointer is not
  returned in rax (158 bytes).
- No component gate changes. The probe and tools are MIT. std is MIT OR Apache-2.0.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-std-thread-spawn
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_std_thread_spawn_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

Results are in [offline.log](offline.log).
