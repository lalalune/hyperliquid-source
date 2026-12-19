#!/bin/bash
# Mutation controls for src/node115-base load_or_default (#115 0x57d2200).
f=src/node115-base/src/file_mod_time_tracker.rs
mkdir -p work/ft-controls
cp $f work/ft-controls/fmt.orig
run() { CARGO_TARGET_DIR=work/ft-controls/target cargo +1.95.0 test --offline --locked -q --manifest-path src/node115-base/Cargo.toml --test file_load_or_default 2>&1 | grep -E "^test .*FAILED|^test result"; echo "exit ${PIPESTATUS[0]}"; }
mut() { echo "== $1"; cp work/ft-controls/fmt.orig $f; python3 -c "import sys;p='$f';s=open(p).read();a,b=sys.argv[1],sys.argv[2];assert s.count(a)==1,a;open(p,'w').write(s.replace(a,b))" "$2" "$3"; run; }
echo "== unmodified"; run
mut "M1 existence instead of a regular-file test" 'if !crate::daily_liner::is_file(&path) {' 'if !std::path::Path::new(&path).exists() {'
mut "M2 load error not retained" '            file.error = Some(error);' '            let _ = error;'
mut "M3 create flag inverted" '            if create {
                write(&value, &path).unwrap();' '            if !create {
                write(&value, &path).unwrap();'
mut "M4 diagnostic not limited" '            report(format_args!("{}", LimitedDisplay(message)));
            let mut file = Self::new(copy' '            report(message);
            let mut file = Self::new(copy'
cp work/ft-controls/fmt.orig $f
git diff --stat -- $f
