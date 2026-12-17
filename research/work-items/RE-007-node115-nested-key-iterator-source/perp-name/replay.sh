set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
mkdir "$1"
rustc -V
python3 -V
sha256sum "$s"/*.rs "$q"/{check.py,replay.sh} "$q"/../perp-dispatch/{check.py,probe.rs} "$q"/../queued-events/probe.rs tools/re007_oracle_sum_115.py
# Keep the input and state printer identical to the previous dispatch test.
sed -e "s|../queued-events/probe.rs|$PWD/$q/../queued-events/probe.rs|" \
 -e 's/perpetual::dispatch(/perpetual::dispatch_with_names(/' \
 -e '/let mut requests/a\        let mut names = vec![];' \
 -e '/^            |event|/i\            |l| { names.push((l.align(),l.size())); names.len()!=fail },' \
 -e 's/requests.len() != fail/true/' \
 -e '/match result/i\        for (a,n) in names {print!("{a}.{n},")} print!(":");' \
 -e '/Err(DispatchError::Build(e))/i\            Err(DispatchError::Build(Error::Name(l))) => print!("name{}.{}",l.align(),l.size()),' \
 -e '/^            for wanted/,$d' "$q/../perp-dispatch/probe.rs" > "$1/main.rs"
cat >> "$1/main.rs" <<'RS'
            for (wanted,mode,skip) in [(0,0,false),(10000,0,false),(30000,1,false),
                (10001,0,false),(10000,2,false),(0,3,false),(10000,0,true)] {
                for fail in 0..=if mode==0 && !skip && wanted!=10001 {12} else {1} {
                    case(index,wanted,skip,mode,fail);
                    println!();
                }
            }
        }
    }
}
fn main(){fixtures::run_all()}
RS
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$s/lib.rs" -O -o "$1/libkeys.rlib"
rustc --edition=2024 --remap-path-prefix="$1=probe" --remap-path-prefix="$PWD=." "$1/main.rs" --extern node115_oracle_nested_keys="$1/libkeys.rlib" -O -o "$1/probe"
sha256sum "$1/probe"|cut -d' ' -f1
python3 -B "$q/check.py" "$1/probe"
