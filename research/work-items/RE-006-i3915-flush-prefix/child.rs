// MIT, RE-006 #3915. The parent and child have identical strides.
// The parent's child vector and the child's recursive vector share a type.
const _: () = {
    assert!(size_of::<Node>() == 168);
    assert!(size_of::<Child>() == 168);
    assert!(std::mem::offset_of!(Node, 2) == 48);
    assert!(std::mem::offset_of!(Child, 2) == 48);
};

#[cfg(test)]
mod recursion {
    use super::*;
    use std::cell::Cell;
    thread_local! { static RELEASED: Cell<usize> = const { Cell::new(0) }; }
    impl Drop for Child {
        fn drop(&mut self) {
            RELEASED.with(|c| c.set(c.get() + 1));
        }
    }
    #[test]
    fn nested_rows() {
        let row = |v| Child("a".into(), "b".into(), v, "c".into(), [0; 9]);
        let root = |v| Node("a".into(), "b".into(), v, "c".into(), [0; 9]);
        for (children, n) in [
            (vec![], 0),
            (vec![row(vec![])], 1),
            (vec![row(vec![]), row(vec![row(vec![])])], 3),
        ] {
            drop(root(children));
            assert_eq!(RELEASED.replace(0), n);
        }
    }
}
