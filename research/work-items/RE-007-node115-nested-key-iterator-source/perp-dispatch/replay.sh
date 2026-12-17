set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
mkdir "$1"
rustc -V
python3 -V
nm --version | head -1
sha256sum "$s"/{lib,native_filter,dispatch,event_vec,spot,perpetual}.rs "$q"/{check.py,probe.rs} "$q"/../{dispatch-drain/check.py,collector-growth/check.py,deferred-growth/trace.py} "$q"/../event-handoff/{check.py,probe.rs} "$q"/../queued-events/{queued.py,probe.rs} "$q"/../{live-take/live.py,filtered-take/check.py,filtered-events/events.py} "$q"/../{spot-status,perp-status,event-growth}/check.py tools/re007_oracle_sum_115.py
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$s/lib.rs" -O -o "$1/libkeys.rlib"
rustc --edition=2024 "$q/probe.rs" --extern node115_oracle_nested_keys="$1/libkeys.rlib" -O -o "$1/probe"
sha256sum "$1/probe"|cut -d' ' -f1
python3 -B "$q/check.py" "$1/probe"
