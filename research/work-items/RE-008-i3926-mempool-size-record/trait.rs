/// Emit a label, six named counts and borrowed keys with their arrival stamps.
#[inline]
fn sizes<'p, K: Serialize, T: Serialize>(
    self,
    row: &(&str, [(&str, u64); 6], Vec<(&'p K, &'p T)>),
) -> Result<Self::Ok, Self::Error> {
    row.serialize(self)
}
