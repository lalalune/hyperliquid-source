#[repr(C)]
pub struct Unit {
    payload: [u8; 2048],
    first: u64,
    second: u64,
}

impl Visit for [u8; 2048] {
    fn visit(&self, out: &mut Node) -> ResultCode {
        bytes(self, out)
    }
    fn children(&self) -> Node {
        Node::Children(vec![None, None])
    }
}

impl Visit for Unit {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> ResultCode {
        group(out, [&[&self.first], &[&self.second], &[&self.payload]])
    }
    fn children(&self) -> Node {
        Node::Children(vec![None, None, None])
    }
}

#[unsafe(no_mangle)]
pub fn triple(s: &[Unit; 3], out: &mut Node) -> ResultCode {
    group(out, [&[&s[0]], &[&s[1]], &[&s[2]]])
}

#[test]
fn order_and_propagation() {
    let units = std::array::from_fn(|i| Unit {
        payload: [10 + i as u8; 2048],
        first: 2 * i as u64,
        second: 2 * i as u64 + 1,
    });
    assert_eq!(triple(&units, &mut slots(2)), Err(Error::ChildCount));
    assert!(LOG.take().events.is_empty());
    let mut out = slots(3);
    assert_eq!(triple(&units, &mut out), Ok(()));
    let trace = LOG.take();
    assert_eq!(trace.events.len(), 6153);
    for (unit, chunk) in units.iter().zip(trace.events.chunks_exact(2051)) {
        assert_eq!(&chunk[..2], &[(8, unit.first), (8, unit.second)]);
        assert_eq!(&chunk[2..2050], &[(1, unit.payload[0] as u64); 2048]);
        assert_eq!(chunk[2050], (8, 2048));
    }
    LOG.with_borrow_mut(|l| l.stop = Some(2053));
    assert_eq!(triple(&units, &mut out), Err(Error::Unseen2));
    let trace = LOG.take();
    assert!(trace.created.is_empty());
    assert_eq!(trace.events.len(), 2054);
}
