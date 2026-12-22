macro_rules! site { ($id:ident, $expr:expr) => {
    #[no_mangle] pub static $id: &std::panic::Location<'static> = $expr;
}; }
