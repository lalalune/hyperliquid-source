# Validation

- Initial `make doctor verify`: passed; exact rebuild not ready.
- `python3 research/work-items/RE-001-i11358-w13n5-storage-prefix-scan/replay.py`:
  passed; 33,800 offline cases, 29 local instruction corruption controls,
  five rejected Rust mutants, one loop test, two equal candidate builds.
- The same replay in two isolated absolute paths: passed with identical output.
- `python3 -m unittest discover -s tests -p test_node115_db_iterator_mode_dispatch.py -v`:
  four tests passed; target static checks only.
- `make reproduce`: passed.
- `make catalogue-check`: failed on pre-existing stale
  `research/catalogue/byte-coverage.json`; no shared generated file changed.
- Final `make verify`: passed, including all packet manifests.
- The first staged diff check found exporter trailing whitespace; it was removed
  without changing instruction bytes. Final focused manifest verification and
  staged `git diff --check`: passed.
- Full unsharded tests, captured binaries, native database I/O and networking:
  not run.

Only the w13n5 packet is staged for this change. A prior w12n5 blob-header
packet appeared as untracked during verification and is left untouched and
excluded. No existing source, packet or generated catalogue is edited.
