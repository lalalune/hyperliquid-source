use node115_locus_scalar_root::HcmMode;
use root::{Error, Node, Status, Visit};

fn write_tag(tag: u64, out: &mut Node) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    let first = slots.first_mut().ok_or(Error::NoSlot)?;
    tag.visit(first.get_or_insert_with(|| tag.children()))
}

#[unsafe(no_mangle)]
pub fn visit_hcm(mode: &HcmMode, out: &mut Node) -> Status {
    match mode {
        HcmMode::Disabled => write_tag(0, out),
        HcmMode::ReduceOnly => write_tag(1, out),
        HcmMode::Enabled => write_tag(2, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_abci::abci_hash::{ReductionNode, blake3_hash};
    use node115_locus_scalar_root::{COMPACT_STATE_BYTES, HCM_OFFSET, LocusScalars};
    use std::cell::RefCell;

    thread_local!(static EVENTS: RefCell<Vec<Option<u64>>> = const { RefCell::new(Vec::new()) });

    #[unsafe(no_mangle)]
    fn seen(value: u64) {
        EVENTS.with_borrow_mut(|events| events.push(Some(value)));
    }

    #[unsafe(no_mangle)]
    fn make_leaf() -> Node {
        EVENTS.with_borrow_mut(|events| events.push(None));
        Node::Leaf(Box::default())
    }

    #[test]
    fn compact_to_slot() {
        let mut image = [0; COMPACT_STATE_BYTES];
        for tag in 0..=2 {
            image[HCM_OFFSET] = tag;
            let scalars = LocusScalars::from_compact(&image).unwrap();
            let run = |out: &mut Node| visit_hcm(&scalars.hcm, out);
            assert_eq!(
                run(&mut Node::Leaf(Box::default())),
                Err(Error::NotChildren)
            );
            assert_eq!(run(&mut Node::Children(vec![])), Err(Error::NoSlot));
            assert!(EVENTS.with_borrow(|events| events.is_empty()));

            let mut out = Node::Children(vec![None, None]);
            run(&mut out).unwrap();
            run(&mut out).unwrap();
            let Node::Children(slots) = out else {
                unreachable!()
            };
            assert!(matches!(slots[..], [Some(Node::Leaf(_)), None]));
            let events = EVENTS.take();
            assert_eq!(events, [None, Some(tag.into()), Some(tag.into())]);
            let rows = scalars.root_rows();
            assert_eq!(rows[2].index, 13);
            let ReductionNode::Nested(inner) = &rows[2].value else {
                unreachable!()
            };
            assert_eq!((inner.len(), inner[0].index), (1, 0));
            let word = events[1].unwrap().to_le_bytes();
            assert_eq!(inner[0].value, ReductionNode::Leaf(blake3_hash(&word)));
        }
    }
}
