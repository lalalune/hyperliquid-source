// The same address operation, colocated with the map implementations.
// Both Buffer specializations use the same fixed-width key on the wire.
trait MapAddress {
    #[inline(never)]
    fn address<W: Writer>(p: &[u8; 20], e: &mut Buffer<W>) -> Result<(), EncodeError> {
        e.writer().write(p)
    }
}
impl MapAddress for BTreeMap<[u8; 20], u64> {}
