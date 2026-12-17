# RE-011-i3921-info-api-json-responses-wave4-115

Clean-room `#![forbid(unsafe_code)]` Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction of **45** uncovered first-party `info-api` (`#3921`) HTTP JSON response constructors totaling **42,532 bytes** across **10** clean-room templates (`0` non-reloc diffs, **`677 / 1,166`** strictly template-invariant zero-peeking relocations placed).

## Summary by Template

| Template | Count | Size | Total Bytes | Template-Invariant Placed Relocs |
| --- | ---: | ---: | ---: | ---: |
| `jr_ref_a` (`&T` struct serialize) | 19 | `939 B` | `17,841 B` | `15 / 26` each |
| `jr_vec_b` (`&Vec<T>` / swapped-arg serialize) | 15 | `939 B` | `14,085 B` | `15 / 26` each |
| `jr_opt_vec_b` (`&Option<Vec<T>>`) | 2 | `994 B` | `1,988 B` | `15 / 26` each |
| `jr_opt_vec_struct` (`&Option<StructVecNiche>`) | 2 | `994 B` | `1,988 B` | `15 / 26` each |
| `jr_opt_niche2` (`&Option<StructNiche2>`) | 2 | `986 B` | `1,972 B` | `15 / 26` each |
| `jr_opt_niche3` (`&Option<StructNiche3>`) | 1 | `986 B` | `986 B` | `15 / 26` |
| `jr_opt_noniche` (`&Option<StructNoNiche>`) | 1 | `986 B` | `986 B` | `16 / 26` |
| `jr_opt_optvec` (`&Option<StructOptVecNiche>`) | 1 | `997 B` | `997 B` | `16 / 26` |
| `jr_wrap16` (`&WrapperAt16`) | 1 | `943 B` | `943 B` | `15 / 26` |
| `jr_unit` (`&()`) | 1 | `746 B` | `746 B` | `15 / 22` |
| **Total** | **45** | — | **42,532 B** | **677 / 1,166** |

## Verification

- `cargo +1.95.0 test --offline --locked` (`5/5` Rust unit tests)
- `python3 -B -O verify.py --build --double-build --verify`
- `python3 -B -O -m unittest tests/test_info_api_i3921_json_responses_wave4_115.py`

All placed relocations are derived strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, unique `.rela.dyn` `.got` entries targeting disjoint non-`info-api` registered windows, disjoint non-`info-api` registered direct callees, and unique printable-ASCII `.rodata` string anchors (`application/json`, `size overflows MAX_SIZE`).
