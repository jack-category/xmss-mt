// Copyright (C) 2026 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! FIPS 180-4 known answers through the one-shot hash, plus helpers.

use sha2::Digest;
use xmss_mt::sha256::{
    Block, IV, block_from_bytes, block_from_halves, block_to_bytes, compress, cv_from_bytes,
    cv_to_bytes, midstate, scalar, sha256,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn sha256_fips_180_4_vectors() {
    let cases: [(&[u8], &str); 4] = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];
    for (msg, want) in cases {
        assert_eq!(
            hex(&sha256(msg)),
            want,
            "message {:?}",
            String::from_utf8_lossy(msg)
        );
    }
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        hex(&sha256(&million_a)),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_one_shot_matches_sha2_all_lengths() {
    let data: Vec<u8> = (0..1000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    for len in 0..=600 {
        let want = sha2::Sha256::digest(&data[..len]);
        assert_eq!(sha256(&data[..len]), want.as_slice(), "len {len}");
    }
}

#[test]
fn sha256_helpers_roundtrip() {
    let bytes: [u8; 64] = core::array::from_fn(|i| (i * 7 + 3) as u8);
    let b: Block = block_from_bytes(&bytes);
    assert_eq!(b[0], 0x030a1118);
    assert_eq!(block_to_bytes(&b), bytes);
    let d = sha256(b"abc");
    assert_eq!(cv_to_bytes(&cv_from_bytes(&d)), d);
    let lo: [u8; 32] = bytes[..32].try_into().unwrap();
    let hi: [u8; 32] = bytes[32..].try_into().unwrap();
    assert_eq!(block_from_halves(&lo, &hi), b);
}

#[test]
fn sha256_midstate_and_compress() {
    // H(prefix || rest) via a midstate equals the one-shot hash.
    let prefix: [u8; 64] = core::array::from_fn(|i| i as u8);
    let rest = [0x55u8; 32];
    let mut msg = prefix.to_vec();
    msg.extend_from_slice(&rest);
    let mut last = [0u8; 64];
    last[..32].copy_from_slice(&rest);
    last[32] = 0x80;
    last[62..].copy_from_slice(&(96u16 * 8).to_be_bytes());
    let mut cv = midstate(&prefix);
    compress(&mut cv, &[block_from_bytes(&last)]);
    assert_eq!(cv_to_bytes(&cv), sha256(&msg));
    // Scalar reference agrees with the dispatching single-stream path.
    let mut cv2 = IV;
    scalar::compress_block(&mut cv2, &block_from_bytes(&prefix));
    scalar::compress_block(&mut cv2, &block_from_bytes(&last));
    assert_eq!(cv2, cv);
}
