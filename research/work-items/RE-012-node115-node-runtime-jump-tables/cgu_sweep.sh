#!/bin/sh
# cgu_sweep.sh OUT: build the RE-008 misc harness (--features alerts) with CARGO_PROFILE_RELEASE_CODEGEN_UNITS unset
# and set to 1 2 8 16 32 64, and print length and sha256 prefix of the Ignore any_inner bodies of each build.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
P=$root/research/work-items/RE-008-alt-state-type-decoders
out=${1:?usage: cgu_sweep.sh OUT}
for n in unset 1 2 8 16 32 64; do
  if [ $n = unset ]; then env -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS $P/build.sh misc $out/cg-$n --features alerts >/dev/null 2>&1
  else CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n $P/build.sh misc $out/cg-$n --features alerts >/dev/null 2>&1; fi
  python3 - "$root" "$out/cg-$n/x86_64-unknown-linux-gnu/release/deps" $n <<'EOF'
import glob, hashlib, importlib.util, sys
spec = importlib.util.spec_from_file_location('e', sys.argv[1] + '/research/work-items/RE-007-alt-serde-visitor-links/extract.py')
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
print(sys.argv[3], sorted((len(b), hashlib.sha256(b).hexdigest()[:8]) for p in glob.glob(sys.argv[2] + '/*.o')
                          for n, (_, _, b, _) in e.functions(p).items() if 'Ignore' in n and 'any_inner' in n))
EOF
done
