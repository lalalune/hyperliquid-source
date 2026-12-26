// Appended to the existing two-map model in a temporary build directory.
impl Visit for Both {
    fn visit(&self, out: &mut Node) -> Code {
        forward(self, out)
    }

    fn children(&self) -> Node {
        allocate(self)
    }
}

#[unsafe(no_mangle)]
pub fn as_visitor(pair: &Both) -> &dyn Visit {
    pair
}
