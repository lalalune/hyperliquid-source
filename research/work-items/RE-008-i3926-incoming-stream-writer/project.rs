/// Write an element selected from a record by a pure field projection.
#[inline]
fn serialize_projected<'b, R, T, P>(&mut self, record: &'b R, project: P) -> Result<(), Self::Error>
where
    R: 'b,
    T: ?Sized + Serialize + 'b,
    P: FnOnce(&'b R) -> &'b T,
{
    self.serialize_element(project(record))
}
