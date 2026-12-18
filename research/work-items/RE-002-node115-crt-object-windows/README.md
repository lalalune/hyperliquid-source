# RE-002: C runtime functions linked into node 115

- Component: foundation as research allocation only; every window is dependency-tagged. Issue #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation. No gate change and no first-party credit.

## Question

Which function bodies in `.text` had no comparison window because unwind-based lists cannot see them, or because
address proximity gave them to the wrong library?

## Result

Eight functions, 334 bytes, all raw-equal. They come from the link in
[RE-002-node115-crt-plt-source-link](../RE-002-node115-crt-plt-source-link/README.md), which had already matched
these bytes but registered no windows. This packet adds the windows, function bounds and callers; the match itself is not new.

| Function | Start | Bytes | Object | Unwind record | Direct callers |
| --- | --- | ---: | --- | --- | ---: |
| `_start` | `0x1419300` | 38 | Scrt1.o | yes | 0 |
| `deregister_tm_clones` | `0x1419330` | 41 | crtbeginS.o | no | 0 |
| `register_tm_clones` | `0x1419360` | 57 | crtbeginS.o | no | 0 |
| `__do_global_dtors_aux` | `0x14193a0` | 57 | crtbeginS.o | no | 0 |
| `frame_dummy` | `0x14193e0` | 9 | crtbeginS.o | no | 0 |
| `__popcountdi2` | `0x63f0960` | 98 | 45c91108d938afe8-popcountdi2.o | no | 25 |
| `atexit` | `0x63f09d0` | 18 | atexit.oS | yes | 3 |
| `pthread_atfork` | `0x63f09f0` | 16 | pthread_atfork.oS | yes | 1 |

- With these windows, the four non-padding `.text` regions without unwind records listed in
  [the gap audit](../RE-002-i3929-release-plt-and-text-gap-audit/README.md) have a source for their CRT and popcount
  parts. The other two regions (zstd and blake3/Keccak assembly) already had windows. Alignment fill is not registered.
- `atexit` and `pthread_atfork` belong to glibc. Their nearest compared neighbour is a compiler-builtins function, so
  proximity alone suggested the wrong owner. All four calls to them come from jemalloc.
- The 25 `__popcountdi2` calls come from RocksDB and jemalloc functions. Inference: those C and C++ objects were compiled
  without `-mpopcnt`.

## Method

Values for relocated fields come from the earlier packet: section bounds, named GOT and PLT slots, and the self-relative DSO
handle. The four GCC helpers share one 185-byte section whose symbols have size zero. Each window runs from its object symbol
to the last instruction before NOP fill. Callers are `e8`/`e9` rel32 sites confirmed by decoding the containing unwind
range from its start; calls made from code without unwind records are not listed, which is why the GCC helpers show none.
`_start`, `__do_global_dtors_aux` and `frame_dummy` are entered through the ELF header and the init/fini arrays.

## Reproduce

```sh
p=research/work-items/RE-002-node115-crt-plt-source-link
python3 -B $p/rebuild.py --cache CACHE --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg --fetch --output-code CODE
python3 research/work-items/RE-002-node115-crt-object-windows/windows.py build CODE CACHE
python3 research/work-items/RE-002-node115-crt-object-windows/windows.py verify
```

`verify` needs only committed files. Both runs are in [offline.log](offline.log). The node is never executed.

## Limits

- GCC 13.2 and 13.3 ship the same `crtbeginS.o` code, so these bytes do not identify the package version.
- `.init`, `.fini` and `.plt` are outside the `.text` denominator and stay in the earlier packet.
- Upstream terms: GCC helpers GPL-3.0-or-later with the GCC Runtime Library Exception; glibc start and nonshared objects
  LGPL-2.1-or-later with their linking exception; `popcountdi2` Apache-2.0 with the LLVM exception.
