// MIT. Stand-in for the out-of-line price text formatter of the node.
#[inline(never)]
pub fn px(x: f64) -> String {
    format!("{:.10}", x)
}
