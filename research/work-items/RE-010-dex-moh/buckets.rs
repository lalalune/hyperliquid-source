impl<'a, K, V> IntoIterator for &'a Buckets<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = BucketIter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter { BucketIter(self.0.iter()) }
}
