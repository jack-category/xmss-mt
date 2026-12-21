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

//! Run in a separate test binary so the child cannot inherit file locks
//! from concurrent FileIndexLog tests.

use xmss_mt::{Error, MemoryIndexLog, Params, SecretKey, Signer, SignerConfig};

#[test]
fn forked_child_cannot_sign() {
    let p = Params::custom(10, 2).unwrap();
    let sk = SecretKey::from_seeds(p, &[14; 32], &[15; 32], &[16; 32]);
    let cfg = SignerConfig {
        chain_stride: None,
        ..Default::default()
    };
    let s = Signer::create(&sk, MemoryIndexLog::new(), cfg).unwrap();
    // Finish tree work before forking so only a log extension is pending.
    s.maintain_all();
    let mut sig = vec![0u8; p.sig_bytes()];
    s.sign_into(b"before", &mut sig).unwrap();
    let reserved = s.reserved_until();
    // SAFETY: no other thread uses this signer. The child checks the
    // fork guards with preallocated state and exits without unwinding.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let ok = matches!(s.sign_into(b"child", &mut sig), Err(Error::Poisoned));
        // Maintenance in the child must not touch the parent's log.
        while s.maintain() {}
        let ok = ok && s.reserved_until() == reserved;
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    s.sign_into(b"parent", &mut sig).unwrap();
}
