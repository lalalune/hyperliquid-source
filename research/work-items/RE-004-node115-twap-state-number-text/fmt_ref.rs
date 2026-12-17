#[inline(never)]
pub fn p10(x: f64) -> String {
    format!("{:.10}", x)
}
#[inline(never)]
pub fn p9(x: f64) -> String {
    format!("{:.9}", x)
}
#[inline(never)]
pub fn w10(x: f64) -> String {
    format!("{:10}", x)
}
#[inline(never)]
pub fn plain(x: f64) -> String {
    format!("{}", x)
}
#[inline(never)]
pub fn d10(x: f64) -> String {
    format!("{:.10?}", x)
}
