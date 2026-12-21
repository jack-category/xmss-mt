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

//! Keys, key generation, signature encoding and verification.

use zeroize::Zeroize;

use crate::Error;
use crate::hash::{
    HashCtx, Node, Scratch, SecretCtx, hash_message, node_from_bytes, node_to_bytes, write_node,
};
use crate::params::{Family, N, PK_BYTES, Params, WOTS_LEN};
use crate::sha256;
use crate::tree::{self, root_from_auth};
use crate::wots;

/// An XMSS / XMSS^MT public key: `OID ‖ root ‖ PUB_SEED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub params: Params,
    pub root: Node,
    pub pub_seed: Node,
}

impl PublicKey {
    /// Decodes a public key that must belong to `params` (the OID is checked).
    pub fn from_bytes(params: Params, b: &[u8]) -> Result<Self, Error> {
        if b.len() != PK_BYTES {
            return Err(Error::InvalidLength);
        }
        let oid = u32::from_be_bytes(b[..4].try_into().unwrap());
        if oid != params.oid {
            return Err(Error::UnknownOid(oid));
        }
        Ok(PublicKey {
            params,
            root: node_from_bytes(&b[4..]),
            pub_seed: node_from_bytes(&b[4 + N..]),
        })
    }

    /// Decodes a public key of a standard set in `family`, taking the
    /// parameters from its OID.
    pub fn from_bytes_family(family: Family, b: &[u8]) -> Result<Self, Error> {
        if b.len() != PK_BYTES {
            return Err(Error::InvalidLength);
        }
        let params = Params::from_oid(family, u32::from_be_bytes(b[..4].try_into().unwrap()))?;
        Self::from_bytes(params, b)
    }

    pub fn to_bytes(&self) -> [u8; PK_BYTES] {
        let mut b = [0u8; PK_BYTES];
        b[..4].copy_from_slice(&self.params.oid.to_be_bytes());
        write_node(&mut b[4..], &self.root);
        write_node(&mut b[4 + N..], &self.pub_seed);
        b
    }

    /// Identifier used by index logs: `SHA-256("xmss-mt key id v1" ‖ family ‖ pk)`.
    pub fn key_id(&self) -> KeyId {
        let mut m = b"xmss-mt key id v1".to_vec();
        m.push(self.params.family as u8);
        m.extend_from_slice(&self.to_bytes());
        KeyId(sha256::sha256(&m))
    }

    /// Verifies `sig` over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        verify(self, msg, sig).is_ok()
    }
}

/// Identifies a key in an [`crate::IndexLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; 32]);

/// The static secret key: seeds and root. The signature index is *not* part
/// of it; it lives in the [`crate::IndexLog`].
pub struct SecretKey {
    pub(crate) params: Params,
    pub(crate) sk_seed: Node,
    pub(crate) sk_prf: Node,
    pub(crate) pub_seed: Node,
    pub(crate) root: Node,
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

const SK_MAGIC: &[u8; 8] = b"XMSSMTK1";
/// Bytes of an encoded secret key.
pub const SK_BYTES: usize = 8 + 1 + 4 + 4 + 4 * N;

impl SecretKey {
    /// Deterministic key generation from the three seeds (the order used by
    /// xmss-reference and liboqs). Computes the top-layer tree.
    pub fn from_seeds(
        params: Params,
        sk_seed: &[u8; N],
        sk_prf: &[u8; N],
        pub_seed: &[u8; N],
    ) -> Self {
        let mut sk = SecretKey {
            params,
            sk_seed: node_from_bytes(sk_seed),
            sk_prf: node_from_bytes(sk_prf),
            pub_seed: node_from_bytes(pub_seed),
            root: [0; 8],
        };
        let ctx = HashCtx::new(&sk.pub_seed);
        let sctx = sk.secret_ctx();
        let (t, _) = tree::full_tree(&ctx, &sctx, params.tree_height(), params.d - 1, 0, None);
        sk.root = *t.root();
        sk
    }

    /// Generates a fresh key with seeds from the operating system RNG.
    pub fn generate(params: Params) -> Result<Self, Error> {
        let mut seed = [0u8; 3 * N];
        getrandom::fill(&mut seed).map_err(|_| Error::Rng)?;
        let sk = Self::from_seeds(
            params,
            seed[..N].try_into().unwrap(),
            seed[N..2 * N].try_into().unwrap(),
            seed[2 * N..].try_into().unwrap(),
        );
        seed.zeroize();
        Ok(sk)
    }

    pub fn params(&self) -> Params {
        self.params
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            params: self.params,
            root: self.root,
            pub_seed: self.pub_seed,
        }
    }

    pub(crate) fn secret_ctx(&self) -> SecretCtx {
        SecretCtx::new(&self.sk_seed, &self.sk_prf)
    }

    /// Encodes the key: `magic ‖ family ‖ oid ‖ h,d ‖ SK_SEED ‖ SK_PRF ‖
    /// PUB_SEED ‖ root`. Our own format (RFC 8391 does not define one). The
    /// result is secret.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut b = Vec::with_capacity(SK_BYTES);
        b.extend_from_slice(SK_MAGIC);
        b.push(self.params.family as u8);
        b.extend_from_slice(&self.params.oid.to_be_bytes());
        b.extend_from_slice(&[self.params.h as u8, self.params.d as u8, 0, 0]);
        for n in [&self.sk_seed, &self.sk_prf, &self.pub_seed, &self.root] {
            b.extend_from_slice(&node_to_bytes(n));
        }
        zeroize::Zeroizing::new(b)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != SK_BYTES || &b[..8] != SK_MAGIC {
            return Err(Error::InvalidLength);
        }
        let family = match b[8] {
            0 => Family::Xmss,
            1 => Family::XmssMt,
            _ => return Err(Error::InvalidParams),
        };
        let oid = u32::from_be_bytes(b[9..13].try_into().unwrap());
        let (h, d) = (b[13] as u32, b[14] as u32);
        let params = if oid == 0 {
            Params::custom(h, d)?
        } else {
            Params::from_oid(family, oid)?
        };
        if params.h != h || params.d != d {
            return Err(Error::InvalidParams);
        }
        let n = |i: usize| node_from_bytes(&b[17 + i * N..]);
        Ok(SecretKey {
            params,
            sk_seed: n(0),
            sk_prf: n(1),
            pub_seed: n(2),
            root: n(3),
        })
    }
}

/// Reads the index field of an encoded signature.
pub fn signature_index(params: &Params, sig: &[u8]) -> Result<u64, Error> {
    if sig.len() != params.sig_bytes() {
        return Err(Error::InvalidLength);
    }
    let ib = params.index_bytes();
    Ok(sig[..ib].iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// Verifies `sig` over `msg` (RFC 8391 Algorithms 14 and 17).
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let ctx = HashCtx::new(&pk.pub_seed);
    let (idx, root0) = bottom_root(pk, &ctx, msg, sig)?;
    let node = upper_root(pk, &ctx, idx, root0, sig);
    if node == pk.root {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// Checks the index and computes the root of the bottom-layer subtree from
/// the message and the signature's first layer.
fn bottom_root(
    pk: &PublicKey,
    ctx: &HashCtx,
    msg: &[u8],
    sig: &[u8],
) -> Result<(u64, Node), Error> {
    let p = &pk.params;
    let idx = signature_index(p, sig)?;
    if p.h < 64 && idx >= p.max_signatures() {
        return Err(Error::InvalidSignature);
    }
    let ib = p.index_bytes();
    let r = node_from_bytes(&sig[ib..]);
    let digest = hash_message(&r, &pk.root, idx, msg);
    Ok((idx, layer_root(p, ctx, idx, 0, &digest, &sig[ib + N..])))
}

/// Root of the subtree at `layer` from the node it signs and that layer's
/// signature bytes.
fn layer_root(p: &Params, ctx: &HashCtx, idx: u64, layer: u32, msg: &Node, bytes: &[u8]) -> Node {
    let mut s = Scratch::default();
    let tree = p.tree_index(idx, layer);
    let leaf = p.leaf_index(idx, layer);
    let nodes: Vec<Node> = bytes[..p.layer_bytes()]
        .as_chunks::<N>()
        .0
        .iter()
        .map(|c| node_from_bytes(c))
        .collect();
    let (wsig, auth) = nodes.split_at(WOTS_LEN);
    let mut pk_ots = wots::pk_from_sig(ctx, layer, tree, leaf, wsig, msg, &mut s);
    let leaf_node = tree::ltrees(ctx, layer, tree, leaf, 1, &mut pk_ots, &mut s)[0];
    root_from_auth(ctx, layer, tree, leaf, &leaf_node, auth, &mut s)
}

/// The bytes of signature layers `1..d` (`sig` has the right length): all
/// that [`upper_root`] reads, and so the cache key of [`Verifier`].
pub(crate) fn upper_layers<'a>(p: &Params, sig: &'a [u8]) -> &'a [u8] {
    &sig[p.index_bytes() + N + p.layer_bytes()..]
}

/// The top root implied by layers `1..d` given the bottom root.
fn upper_root(pk: &PublicKey, ctx: &HashCtx, idx: u64, root0: Node, sig: &[u8]) -> Node {
    let p = &pk.params;
    let layers = upper_layers(p, sig).chunks_exact(p.layer_bytes());
    (1..p.d).zip(layers).fold(root0, |node, (layer, bytes)| {
        layer_root(p, ctx, idx, layer, &node, bytes)
    })
}

/// A verifier for one public key that remembers the upper layers of
/// recently verified signatures.
///
/// All signatures of one bottom-layer subtree (2^h' consecutive indices)
/// carry identical bytes for layers `1..d`. After one such signature has
/// been fully verified, later ones whose recomputed bottom root and upper
/// bytes match exactly are accepted after checking only the bottom layer:
/// full verification would recompute the same values, so the result is
/// identical to [`verify`] (no extra malleability) at about `1/d` of the
/// cost. Keeps the two most recent subtrees, so messages arriving out of
/// order around a subtree boundary stay fast.
pub struct Verifier {
    pk: PublicKey,
    ctx: HashCtx,
    cache: std::sync::RwLock<[Option<std::sync::Arc<Verified>>; 2]>,
}

struct Verified {
    tree0: u64,
    root0: Node,
    upper: Vec<u8>,
}

impl Verifier {
    pub fn new(pk: PublicKey) -> Self {
        let ctx = HashCtx::new(&pk.pub_seed);
        Verifier {
            pk,
            ctx,
            cache: std::sync::RwLock::new([None, None]),
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Verifies `sig` over `msg`; same result as [`verify`].
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let p = &self.pk.params;
        let (idx, root0) = bottom_root(&self.pk, &self.ctx, msg, sig)?;
        if p.d == 1 {
            return if root0 == self.pk.root {
                Ok(())
            } else {
                Err(Error::InvalidSignature)
            };
        }
        let tree0 = p.tree_index(idx, 0);
        let upper = upper_layers(p, sig);
        if self.is_cached(tree0, &root0, upper) {
            return Ok(());
        }
        if upper_root(&self.pk, &self.ctx, idx, root0, sig) != self.pk.root {
            return Err(Error::InvalidSignature);
        }
        self.remember(tree0, root0, upper);
        Ok(())
    }
}

impl Verifier {
    pub(crate) fn ctx(&self) -> &HashCtx {
        &self.ctx
    }

    /// Whether this exact (bottom tree, bottom root, upper bytes) triple was
    /// fully verified before. `upper` is [`upper_layers`] of the signature.
    ///
    /// The upper layers' result is a function of exactly these three values
    /// (and the key): their tree and leaf indices come from the bottom tree
    /// index, the node they sign is the bottom root, and [`upper_root`]
    /// reads nothing but these bytes.
    pub(crate) fn is_cached(&self, tree0: u64, root0: &Node, upper: &[u8]) -> bool {
        self.cache
            .read()
            .unwrap()
            .iter()
            .flatten()
            .any(|v| v.tree0 == tree0 && v.root0 == *root0 && v.upper == upper)
    }

    /// Records a fully verified triple (keeps the newest two subtrees).
    pub(crate) fn remember(&self, tree0: u64, root0: Node, upper: &[u8]) {
        let v = std::sync::Arc::new(Verified {
            tree0,
            root0,
            upper: upper.to_vec(),
        });
        let mut c = self.cache.write().unwrap();
        let slot = match c
            .iter()
            .position(|e| e.as_ref().is_none_or(|e| e.tree0 == tree0))
        {
            Some(i) => i,
            None => (0..2)
                .min_by_key(|&i| c[i].as_ref().map_or(0, |e| e.tree0))
                .unwrap(),
        };
        c[slot] = Some(v);
    }
}
