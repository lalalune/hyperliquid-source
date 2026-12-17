// Layout witnesses only. Distinct IDs preserve separate dynamic visitor tables.
type Triple = Leaf<[u64; 3], 0>;
type Address = Leaf<[u8; 20], 0>;
type Flag = Leaf<u8, 1>;
macro_rules! visitors {
    ($($entry:ident => $body:ident: $k:ty, $v:ty;)+) => {
        maps! { $($body: $k, $v;)+ }
        $(
            #[unsafe(no_mangle)]
            pub fn $entry(m: &Map<$k, $v>, out: &mut Node) -> u8 {
                $body(m, out)
            }
        )+
    };
}

visitors! {
    forward_0 => map_0: Triple, Leaf<[u64; 3], 1>;
    forward_1 => map_1: Triple, Flag;
    forward_2 => map_2: Triple, Leaf<[u64; 2], 1>;
    forward_3 => map_3: Leaf<u8, 0>, Leaf<[u64; 6], 1>;
    forward_4 => map_4: Triple, Leaf<u64, 1>;
    forward_5 => map_5: Leaf<[u8; 32], 0>, Flag;
    forward_6 => map_6: Triple, Leaf<[u64; 6], 1>;
    forward_7 => map_7: Leaf<u64, 0>, Flag;
    forward_8 => map_8: Triple, Leaf<u32, 1>;
    forward_9 => map_9: Triple, Leaf<[u64; 4], 1>;
    forward_10 => map_10: Leaf<[u8; 32], 0>, Leaf<[u64; 9], 1>;
    forward_11 => map_11: Address, Flag;
    forward_12 => map_12: Address, Leaf<[u64; 3], 1>;
    forward_13 => map_13: Address, Leaf<u64, 1>;
    forward_14 => map_14: Leaf<u32, 0>, Leaf<[u64; 2], 1>;
    forward_15 => map_15: Address, Leaf<[u64; 4], 1>;
    forward_16 => map_16: Leaf<u64, 0>, Leaf<[u64; 9], 1>;
    forward_17 => map_17: Leaf<[u64; 2], 0>, Leaf<[u64; 4], 1>;
    forward_18 => map_18: Leaf<u8, 0>, Leaf<[u64; 3], 1>;
    forward_19 => map_19: Address, Len;
    forward_20 => map_20: Leaf<u64, 0>, Leaf<u64, 0>;
}
