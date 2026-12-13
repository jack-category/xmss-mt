//! Keys, key generation, signature encoding and verification.

use zeroize::Zeroize;

use crate::Error;
use crate::hash::{HashCtx, Node, Scratch, SecretCtx, hash_message, node_from_bytes, node_to_bytes, write_node};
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
        Ok(PublicKey { params, root: node_from_bytes(&b[4..]), pub_seed: node_from_bytes(&b[4 + N..]) })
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
        f.debug_struct("SecretKey").field("params", &self.params).finish_non_exhaustive()
    }
}

const SK_MAGIC: &[u8; 8] = b"XMSSMTK1";
/// Bytes of an encoded secret key.
pub const SK_BYTES: usize = 8 + 1 + 4 + 4 + 4 * N;

impl SecretKey {
    /// Deterministic key generation from the three seeds (the order used by
    /// xmss-reference and liboqs). Computes the top-layer tree.
    pub fn from_seeds(params: Params, sk_seed: &[u8; N], sk_prf: &[u8; N], pub_seed: &[u8; N]) -> Self {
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
        PublicKey { params: self.params, root: self.root, pub_seed: self.pub_seed }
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
        let params = if oid == 0 { Params::custom(h, d)? } else { Params::from_oid(family, oid)? };
        if params.h != h || params.d != d {
            return Err(Error::InvalidParams);
        }
        let n = |i: usize| node_from_bytes(&b[17 + i * N..]);
        Ok(SecretKey { params, sk_seed: n(0), sk_prf: n(1), pub_seed: n(2), root: n(3) })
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
    let p = &pk.params;
    let idx = signature_index(p, sig)?;
    if p.h < 64 && idx >= p.max_signatures() {
        return Err(Error::InvalidSignature);
    }
    let ib = p.index_bytes();
    let r = node_from_bytes(&sig[ib..]);
    let ctx = HashCtx::new(&pk.pub_seed);
    let mut s = Scratch::default();
    let mut node = hash_message(&r, &pk.root, idx, msg);
    let th = p.tree_height() as usize;
    let mut off = ib + N;
    let mut nodes = Vec::with_capacity(WOTS_LEN + th);
    for layer in 0..p.d {
        let tree = p.tree_index(idx, layer);
        let leaf = p.leaf_index(idx, layer);
        nodes.clear();
        nodes.extend(sig[off..off + p.layer_bytes()].as_chunks::<N>().0.iter().map(|c| node_from_bytes(c)));
        off += p.layer_bytes();
        let (wsig, auth) = nodes.split_at(WOTS_LEN);
        let mut pk_ots = wots::pk_from_sig(&ctx, layer, tree, leaf, wsig, &node, &mut s);
        let leaf_node = tree::ltrees(&ctx, layer, tree, leaf, 1, &mut pk_ots, &mut s)[0];
        node = root_from_auth(&ctx, layer, tree, leaf, &leaf_node, auth, &mut s);
    }
    if node == pk.root { Ok(()) } else { Err(Error::InvalidSignature) }
}
