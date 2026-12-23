#!/usr/bin/env bash
# Source controls: each edit of probe.rs must make verify.py reject the fresh build.
# Usage: controls.sh WORK, where WORK/base holds a finished build.sh output (its deps are reused). MIT.
set -u
p=research/work-items/RE-001-node115-median-rate-bucket-run
work=$1
run() {
    name=$1 old=$2 new=$3
    dir=$work/ctl/a/b/$name
    mkdir -p "$dir"
    ln -sfn "$PWD/src" "$work/ctl/src"
    cp "$p/probe.rs" "$p/guardenv.rs" "$p/driver.rs" "$dir/"
    python3 -c "import sys; f=sys.argv[1]; s=open(f).read(); assert s.count(sys.argv[2]) == 1; open(f, \"w\").write(s.replace(sys.argv[2], sys.argv[3]))" "$dir/probe.rs" "$old" "$new"
    DEPS=$work/base PROBE_ROOT=$dir bash "$p/build.sh" "$work/out-$name" > "$work/build-$name.log" 2>&1 || { echo "$name: build failed"; return; }
    if out=$(python3 -B "$p/verify.py" "$work/out-$name" 2>&1); then echo "$name: ACCEPTED (control failed)"; else echo "$name: rejected: $(echo "$out" | tail -1)"; fi
}
run unguarded-loop "if !expired.is_empty() {" "if true {"
run due-inclusive "let due = bucket > state.guard.last;" "let due = bucket >= state.guard.last;"
run zero-checked-period "pub period: NonZeroU64," "pub period: u64,"
run no-extra-captures "std::hint::black_box((&flag, &name, &marker));" "std::hint::black_box(());"
