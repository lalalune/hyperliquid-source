#![crate_type="lib"]
use std::collections::btree_map::Iter;
macro_rules! probe {
    ($id:ident,$k:ty,$v:ty) => {
        #[unsafe(no_mangle)]
        pub fn $id<'a>(i: &mut Iter<'a, $k, $v>)->Option<(&'a $k,&'a $v)> { i.next() }
    };
}
probe!(row7,[u8;20],[u8;21]);
probe!(row27,[u8;20],u64);
probe!(row20,[u8;20],[u64;4]);
probe!(row21,u64,[u64;9]);
