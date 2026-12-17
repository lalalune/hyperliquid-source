//! Stand-in for the action error. Tags and owned payloads follow the node's destructor `0x2df6730`.
#[allow(dead_code)]
pub enum ActionError {
    E000(u16), E001([u64; 12]), E002, E003, E004, E005, E006, E007, E008, E009, E010, E011, E012, E013, E014, E015,
    E016, E017, E018, E019, E020, E021, E022, E023, E024, E025, E026, E027, E028, E029, E030, E031,
    E032, E033, E034, E035, E036, E037, E038, E039, E040, E041, E042, E043, E044, E045, E046, E047,
    E048, E049, E050, E051, E052, E053, E054, E055, E056, E057, E058, E059, E060, E061(Option<Option<String>>),
    E062(String), E063, E064, E065, E066, E067, E068, E069, E070, E071, E072, E073, E074, E075, E076,
    E077, E078, E079, E080, E081, E082(String), E083, E084, E085, E086, E087, E088, E089, E090, E091,
    E092, E093, E094, E095, E096, E097, E098, E099, E100, E101, E102, E103, E104(String), E105, E106,
    E107, E108, E109, E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E120, E121, E122,
    E123, E124, E125, E126(anyhow::Error), E127, E128, E129, E130, E131, E132, E133, E134(String),
    E135(String), E136, E137(anyhow::Error), E138, E139, E140, E141, E142, E143, E144, E145, E146, E147,
    E148, E149, E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E160, E161, E162, E163,
    E164, E165, E166, E167, E168, E169, E170, E171, E172, E173, E174, E175, E176, E177, E178, E179,
    E180, E181, E182, E183, E184, E185, E186, E187, E188, E189(String), E190, E191, E192(Source),
    E193(Reason), E194(serde_json::Error), E195, E196, E197, E198, E199(String), E200(Option<Option<String>>),
    E201, E202, E203, E204, E205, E206, E207, E208, E209, E210, E211, E212, E213, E214, E215(Tagged),
    E216(Tagged), E217, E218, E219, E220, E221, E222, E223, E224, E225, E226, E227, E228, E229, E230,
    E231, E232, E233, E234, E235, E236, E237, E238, E239, E240(String), E241, E242, E243, E244, E245,
    E246, E247, E248, E249, E250, E251, E252, E253, E254, E255, E256, E257, E258, E259, E260,
    E261(String, Vec<u128>), E262, E263(String), E264, E265(String), E266, E267, E268, E269, E270, E271,
    E272, E273, E274, E275, E276, E277, E278, E279, E280, E281, E282, E283, E284, E285, E286, E287,
    E288, E289, E290, E291, E292, E293, E294, E295, E296, E297, E298, E299, E300, E301, E302, E303,
    E304, E305, E306, E307, E308, E309, E310, E311, E312, E313, E314, E315, E316, E317, E318, E319,
    E320, E321, E322, E323, E324, E325, E326, E327, E328, E329, E330, E331, E332, E333, E334, E335,
    E336, E337, E338, E339, E340, E341, E342, E343, E344, E345, E346, E347, E348, E349, E350, E351,
    E352(Nested), E353, E354, E355, E356, E357, E358, E359, E360, E361, E362, E363, E364, E365, E366,
    E367(String), E368, E369, E370, E371, E372, E373, E374, E375, E376, E377, E378, E379, E380,
    E381(String), E382, E383, E384, E385, E386, E387, E388, E389, E390, E391, E392(Option<Option<String>>),
    E393, E394, E395, E396, E397, E398, E399, E400, E401, E402, E403, E404, E405, E406, E407, E408,
    E409, E410, E411, E412, E413, E414, E415, E416, E417,
}

/// Text behind a small field.
#[allow(dead_code)]
pub struct Tagged(pub u64, pub String);

#[allow(dead_code)]
pub enum Source {
    Read(std::io::Error),
    Write(std::io::Error),
    S2(u8),
    S3,
    S4,
    Text(String),
    Other(String),
    S7,
}

#[allow(dead_code)]
pub enum Reason {
    Io(&'static u64, std::io::Error),
    R1,
    R2,
    R3,
    Text(String),
}

/// Error of a lower layer, 0x60 bytes with a byte tag.
#[allow(dead_code)]
pub enum Nested {
    N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19, N20(u8),
    N21(String), N22, N23, N24, N25, N26, N27(String), N28, N29(String), N30(String), N31(u64, String), N32, N33,
    N34(u128, [u64; 3], String, u64), N35, N36(Box<dyn std::error::Error + Send + Sync>),
}
