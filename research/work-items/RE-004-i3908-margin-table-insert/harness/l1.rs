//! Custom margin tables of the perp metadata, node #115 `0x3c42880`. MIT.

/// By layout only: a two-byte tag, 0x1a2 values, 0x70 bytes. The unnamed variants fill the tag range.
pub mod error {
    #[allow(dead_code)]
    pub enum Error {
        E0(String),
        E1([u8; 6], u64, [u128; 6]),
        E2(String, String),
        E3(Vec<[u8; 20]>),
        E4(Box<Error>),
        E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26,
        E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38, E39, E40, E41, E42, E43, E44, E45, E46, E47,
        E48, E49, E50, E51, E52, E53, E54, E55, E56, E57, E58, E59, E60, E61, E62, E63, E64, E65, E66, E67, E68,
        E69, E70, E71, E72, E73, E74, E75, E76, E77, E78, E79, E80, E81, E82, E83, E84, E85, E86, E87, E88, E89,
        E90, E91, E92, E93, E94, E95, E96, E97, E98, E99, E100, E101, E102, E103, E104, E105, E106, E107, E108,
        E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122, E123, E124, E125, E126,
        E127, E128, E129, E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E140, E141, E142, E143, E144,
        E145, E146, E147, E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162,
        E163, E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E180,
        E181, E182, E183, E184, E185, E186, E187, E188, E189, E190, E191, E192, E193, E194, E195, E196, E197, E198,
        E199, E200, E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215, E216,
        E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230, E231, E232, E233, E234,
        E235, E236, E237, E238, E239, E240, E241, E242, E243, E244, E245, E246, E247, E248, E249, E250, E251, E252,
        E253, E254, E255, E256, E257, E258, E259, E260, E261, E262, E263, E264, E265, E266, E267, E268, E269, E270,
        E271, E272, E273, E274, E275, E276, E277, E278, E279, E280, E281, E282, E283, E284, E285, E286, E287, E288,
        E289, E290, E291, E292, E293, E294, E295, E296, E297, E298, E299, E300, E301, E302, E303, E304, E305, E306,
        E307, E308, E309, E310, E311, E312, E313, E314, E315, E316, E317, E318, E319, E320, E321, E322, E323, E324,
        E325, E326, E327, E328, E329, E330, E331, E332, E333, E334, E335, E336, E337, E338, E339, E340, E341, E342,
        E343, E344, E345, E346, E347, E348, E349, E350, E351, E352, E353, E354, E355, E356, E357, E358, E359, E360,
        E361, E362, E363, E364, InvalidTable, E366, E367, E368, E369, E370, E371, E372, E373, E374, E375, E376,
        E377, E378, TooManyTables, E380, E381, E382, E383, E384, E385, E386, E387, E388, E389, E390, E391, E392,
        E393, E394, E395, E396, E397, E398, E399, E400, E401, E402, E403, E404, E405, E406, E407, E408, E409, E410,
        E411, E412, E413, E414, E415, E416, E417,
    }
    const _: () = assert!(std::mem::size_of::<Error>() == 0x70);
}

/// The static that is forced after an insert. Its value and purpose in the node are not known.
pub mod setting {
    pub(crate) static SETTING: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| std::env::args().collect());
}

pub mod table {
    use base::l1_map::L1Map;
    use std::mem::{offset_of, size_of};

    pub struct Tier {
        pub upper: Option<u64>,
        pub deduction: u64,
        pub leverage: std::num::NonZeroU8,
    }

    pub struct Table {
        pub description: String,
        pub tiers: L1Map<u64, Tier>,
        pub word: u64,
    }

    /// The perp metadata up to the map; the head is not modelled.
    #[repr(C)]
    pub struct Meta {
        pub head: [u64; 6],
        pub custom: L1Map<u32, Table>,
    }

    const _: () = {
        assert!(size_of::<(u64, Tier)>() == 0x28 && size_of::<Table>() == 0x40 && size_of::<(u32, Table)>() == 0x48);
        assert!(offset_of!(Table, tiers) == 0x18 && offset_of!(Table, word) == 0x38 && offset_of!(Meta, custom) == 0x30);
    };
}

/// Other users of the same maps. Without them the collection functions have one caller and are inlined.
pub mod users {
    use crate::table::*;
    use base::l1_map::L1Map;

    pub fn first(word: u64) -> Meta {
        let mut custom = L1Map::new();
        custom.insert(50, Table { description: String::new(), tiers: L1Map::new(), word });
        Meta { head: [0; 6], custom }
    }

    pub fn eat(meta: Meta) {
        drop(meta);
    }

    pub fn tier(table: &mut Table, bound: u64, tier: Tier) {
        table.tiers.insert(bound, tier);
    }
}

pub mod margin {
    use crate::{error::Error, setting::SETTING, table::*};
    use std::sync::LazyLock;

    /// Ids up to this one are not custom.
    const LAST_RESERVED: u32 = 50;
    const MAX_CUSTOM: usize = 99;

    impl Meta {
        /// Store a table under the next free id.
        pub fn insert_table(&mut self, table: Table) -> Result<(), Error> {
            if self.custom.len() > MAX_CUSTOM {
                return Err(Error::TooManyTables);
            }
            let last = match self.custom.last_key_value() {
                Some((id, _)) => *id,
                None => return Err(Error::InvalidTable),
            };
            let id = match last.checked_add(1) {
                Some(id) if id > LAST_RESERVED => id,
                _ => return Err(Error::InvalidTable),
            };
            self.custom.insert(id, table);
            LazyLock::force(&SETTING);
            Ok(())
        }
    }
}
