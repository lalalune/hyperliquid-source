// Native syntax probe only. No target code or generated bindings are linked.
use regex_syntax::hir::{HirKind, Look};

fn main() {
    let pattern = std::env::args().nth(1).unwrap();
    let hir = regex_syntax::parse(&pattern).unwrap();
    let HirKind::Concat(parts) = hir.kind() else {
        panic!()
    };
    let [start, group, end] = parts.as_slice() else {
        panic!()
    };
    assert_eq!(start.kind(), &HirKind::Look(Look::Start));
    assert_eq!(end.kind(), &HirKind::Look(Look::End));
    let HirKind::Capture(cap) = group.kind() else {
        panic!()
    };
    assert_eq!(cap.index, 1);
    let HirKind::Literal(bytes) = cap.sub.kind() else {
        panic!()
    };
    println!("{}", std::str::from_utf8(&bytes.0).unwrap());
}
