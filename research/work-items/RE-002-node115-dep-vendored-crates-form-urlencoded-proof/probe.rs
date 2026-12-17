pub struct Query<'a> {
    url: Option<&'a mut String>,
    _fragment: Option<String>,
}
impl Target for Query<'_> {
    type Finished = Self;
    fn as_mut_string(&mut self) -> &mut String {
        self.url.as_mut().unwrap()
    }
    fn finish(self) -> Self {
        self
    }
}
#[no_mangle]
pub fn pair<'a, 'b>(
    s: &'a mut Serializer<'b, Query<'b>>,
    k: &str,
    v: &str,
) -> &'a mut Serializer<'b, Query<'b>> {
    s.append_pair(k, v)
}
fn main() {}
