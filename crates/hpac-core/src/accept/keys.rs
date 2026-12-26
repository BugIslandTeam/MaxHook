pub const HPAC5_PRODUCTION_KEYS: [[u8; 32]; 3] = [
    [
        0xda, 0x98, 0x1a, 0x0d, 0x08, 0x63, 0x92, 0xb1, 0xac, 0xc3, 0xb3, 0x8d, 0x71, 0x97, 0xef,
        0x3a, 0xb9, 0x9e, 0x5b, 0x64, 0xa8, 0x3e, 0xc0, 0xa9, 0x35, 0x04, 0x4f, 0x45, 0x09, 0xa2,
        0x27, 0x5f,
    ],
    [
        0xb3, 0xfd, 0x7f, 0xee, 0xae, 0x89, 0x21, 0x41, 0x98, 0x79, 0xc8, 0x3b, 0x5e, 0xe6, 0x22,
        0x6d, 0x13, 0x5a, 0xb1, 0xc6, 0x32, 0x47, 0xbb, 0x4e, 0x75, 0x58, 0x02, 0xfe, 0xc6, 0x8e,
        0xff, 0xa2,
    ],
    [
        0xb2, 0x10, 0x48, 0x8d, 0xa7, 0x43, 0xff, 0x28, 0x6b, 0x51, 0x97, 0xcd, 0x00, 0xb7, 0x40,
        0x47, 0x44, 0xcf, 0xc2, 0x0c, 0xb1, 0xe7, 0x59, 0xfe, 0xd1, 0x97, 0x63, 0x43, 0xcd, 0x73,
        0x73, 0x19,
    ],
];

pub const HPAC4_MAC_KEYS: [&[u8; 48]; 3] = [
    b"ac-mac-key-v3-01::AdedOEsPYz85eF4hskBXe3mCVp2ZEJ",
    b"ac-mac-key-v3-02::VQemgP9ZqH2naFyvNt1JkKG3cr3G2T",
    b"ac-mac-key-v3-03::GvDg9UNILhtc039VwnuyMpXXS0sPNO",
];

pub const HPAC4_WRAP_KEYS: [&[u8; 49]; 3] = [
    b"ac-wrap-key-v3-01::mtKaedcbWEvEnTDZPAhGsqLvMO5WsZ",
    b"ac-wrap-key-v3-02::uqSUYq5JfgIimd5ZO2NTPeQ6r5sXZ4",
    b"ac-wrap-key-v3-03::j85xtCBX9zjGrXxT0OQb732L5MCUjb",
];

#[must_use]
pub const fn hpac5_production_key(kind: u8) -> Option<&'static [u8; 32]> {
    match kind {
        1 => Some(&HPAC5_PRODUCTION_KEYS[0]),
        2 => Some(&HPAC5_PRODUCTION_KEYS[1]),
        3 => Some(&HPAC5_PRODUCTION_KEYS[2]),
        _ => None,
    }
}

#[must_use]
pub const fn hpac4_mac_key(mac_key_id: u8) -> Option<&'static [u8; 48]> {
    match mac_key_id {
        1 => Some(HPAC4_MAC_KEYS[0]),
        2 => Some(HPAC4_MAC_KEYS[1]),
        3 => Some(HPAC4_MAC_KEYS[2]),
        _ => None,
    }
}

#[must_use]
pub const fn hpac4_wrap_key(wrap_key_id: u8) -> Option<&'static [u8; 49]> {
    match wrap_key_id {
        1 => Some(HPAC4_WRAP_KEYS[0]),
        2 => Some(HPAC4_WRAP_KEYS[1]),
        3 => Some(HPAC4_WRAP_KEYS[2]),
        _ => None,
    }
}
