//! Log files at start-up. Names are inferred; blank lines keep the node's line number.
use crate::{build_mode::ARGUMENTS, day::today, fu, static_config::STATIC_CONFIG};
use std::sync::LazyLock;







































































































































/// Keep the non-empty `error` and `warn` files of today under the first free `_backup<n>` name.
pub fn set_logs_aside(name: &str) {
    ["error", "warn"].into_iter().for_each(|level| {
        let path = format!("{}/data/log/{}/{}/{}", STATIC_CONFIG.dir, name, level, today());
        if !fu::is_file(&path) || match std::fs::metadata(&path) {
            Ok(m) => m.len() == 0,
            Err(e) => {
                drop(e);
                false
            }
        } {
            return;
        }
        let mut n = 0;
        loop {
            let to = format!("{path}_backup{n}");
            if !fu::is_file(&to) {
                let renaming_result = fu::rename(&path, &to);
                match renaming_result {
                    Ok(()) => eprintln!("renamed {path} -> {to}"),
                    Err(e) => drop(e),
                }
                break;
            }
            bump(&mut n);
        }
    });
}
/// The node forces the lazily built argument summary before each addition.
#[inline]
fn bump(n: &mut u64) {
    LazyLock::force(&ARGUMENTS);
    *n = n.saturating_add(1);
}
// Other users of the error drop keep it out of line, as in the node.
#[inline(never)]
pub fn drops() { drop(std::hint::black_box(None::<std::io::Error>)); }
#[inline(never)]
pub fn drops2() { drop(std::hint::black_box(None::<std::io::Error>)); drop(std::hint::black_box(None::<std::io::Error>)); }
#[inline(never)]
pub fn keep() -> usize { std::ptr::drop_in_place::<std::io::Error> as usize }
