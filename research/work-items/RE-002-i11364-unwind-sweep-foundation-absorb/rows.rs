// Preserve order, ownership and the size hint. Use Iterator's default fold
// instead of the deque's specialized fold when collecting the promoted tree.
#[repr(transparent)]
struct Rows<T>(std::collections::vec_deque::IntoIter<T>);

impl<T> Iterator for Rows<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
