set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
mkdir "$1"
rustc -V
python3 -V
sha256sum "$s"/*.rs "$q"/{check.py,replay.sh} "$q"/../spot-dispatch/{check.py,probe.rs} "$q"/../queued-events/probe.rs tools/re007_oracle_sum_115.py
# Keep both map projections and the full event printer from spot-dispatch.
sed -e "s|../queued-events/probe.rs|$PWD/$q/../queued-events/probe.rs|" \
 -e 's/if mode != 0 {/if mode != 0 \&\& mode != 7 \&\& mode != 8 {/' \
 -e 's/tables.dispatch(/tables.dispatch_with_literal(/' \
 -e '/let mut requests/a\        let mut names = vec![];' \
 -e '/^            |event|/i\            |l| { names.push((l.align(),l.size())); names.len()!=fail },' \
 -e 's/requests.len() != fail/true/' \
 -e '/match result/i\        for (a,n) in names {print!("{a}.{n},")} print!(":");' \
 -e '/Err(DispatchError::Build(e))/i\            Err(DispatchError::Build(Error::Literal(l))) => print!("literal{}.{}",l.align(),l.size()),' \
 -e '/^            for wanted/,$d' "$q/../spot-dispatch/probe.rs" > "$1/main.rs"
cat >> "$1/main.rs" <<'RS'
            for (wanted,mode,skip) in [(0,0,false),(0,0,true),(0,5,false),(0,7,false),
                (0,8,false),(1,0,false),(2,0,false)] {
                for fail in 0..=if mode==0 && wanted==0 {12} else {1} {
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
