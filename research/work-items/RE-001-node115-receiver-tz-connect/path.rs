use std::sync::Arc;
#[unsafe(no_mangle)]
pub fn join(parent: &str, route: &Arc<str>) -> String {
    let prefix = parent.strip_suffix("/*__private__axum_nest_tail_param").unwrap_or(parent);
    format!("{prefix}{route}")
}
fn main() { std::hint::black_box(join); }
