fn collect<T>(iter: std::vec::IntoIter<Box<T>>) -> Vec<Box<T>> {
    iter.collect()
}
fn keep_rebuild<T>(_: &T) {
    black_box(collect::<T> as fn(std::vec::IntoIter<Box<T>>) -> Vec<Box<T>>);
}
