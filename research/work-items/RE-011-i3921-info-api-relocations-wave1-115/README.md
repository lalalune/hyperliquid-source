# RE-011-i3921-info-api-relocations-wave1-115

Zero-peeking relocation placement wave (Wave 1) for **126** registered first-party `info-api` (`#3921`) windows in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- **123 `RE-012-i3929-node-info-request-visitor-defaults` windows (`14,104 B`):**
  - `82` Variant-A (`102 B`, `6`-reloc) windows: places `5/6` global relocations per window (`+37` unique `.rela.dyn` GOT -> `foundation` `node115-rmp-json-w13-5c54bd0`, `+62`/`+84` `foundation` `node115-deps-wave-newtypes-2780900`, `+92` `.plt` `_Unwind_Resume`, `+98` unique `.rela.dyn` GOT -> `foundation` `node115-std-1680cab`) = **410 relocations**.
  - `41` Variant-B (`140 B`, `5`-reloc) windows: places `4/5` global relocations per window (`+57` unique `.rela.dyn` GOT -> `foundation` `node115-rmp-json-w13-5c54bd0`, `+93`/`+128` unique `.rela.dyn` GOT -> `foundation` `node115-native-w3-tls-0320`, `+136` `.plt` `_Unwind_Resume`) = **164 relocations**.
- **3 `RE-011-i3921-info-api-json-serializers-wave2-115` windows (`SpotToken`, `FrontendOpenOrder`, `WebData3UserState`):**
  - Places the `u64` map-entry call via disjoint `foundation` window `node115-i3925-vaults-json-u64-entry-2ebf720` = **3 relocations**, upgrading **`SpotToken` (`629 B`)** and **`FrontendOpenOrder` (`513 B`)** to **100.00% raw-equal (`0` remaining relocations)**.
- **Zero-peeking guarantee:** `place_window_zero_peeking` never reads target `.text` bytes; every placed displacement is computed exclusively from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn`, and strictly disjoint `foundation` windows (`component == "foundation"`).

## Verification

- `python3 -B -O research/work-items/RE-011-i3921-info-api-relocations-wave1-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_info_api_i3921_relocations_wave1_115.py`
