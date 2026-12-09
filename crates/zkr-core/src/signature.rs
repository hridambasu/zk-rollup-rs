//! Schnorr signatures over BabyJubJub (`ark-ed-on-bn254`).
//!
//! BabyJubJub's base field is the BN254 scalar field, so curve arithmetic is
//! native to the circuit and a signature costs only a few thousand
//! constraints to verify.
//!
//! * Key pair: `sk ∈ F_l`, `pk = sk·G`.
//! * Signing `m`: `r = H_sha256(sk, m) mod l`, `R = r·G`,
//!   `e = Poseidon(R.x, R.y, pk.x, pk.y, m)`, `s = r + e·sk mod l`.
//! * Verification: `s·G == R + e·pk`.
//!
//! Nonces are derived deterministically from the secret key and message, so
//! signing never depends on a source of randomness.

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bn254::{EdwardsAffine, Fr as Scalar};
use ark_ff::{AdditiveGroup, BigInteger, PrimeField, UniformRand, Zero};
use ark_std::rand::Rng;
use sha2::{Digest, Sha256};

use crate::{
    poseidon::{self, Domain},
    Fr,
};

/// A BabyJubJub public key, stored as raw affine coordinates.
///
/// The all-zero value is used as the public key of an unregistered account
/// slot in the state tree. It is not a point on the curve, so no valid
/// signature exists for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublicKey {
    /// Affine x-coordinate.
    pub x: Fr,
    /// Affine y-coordinate.
    pub y: Fr,
}

impl PublicKey {
    /// The placeholder key of an empty account.
    pub const EMPTY: Self = Self {
        x: Fr::ZERO,
        y: Fr::ZERO,
    };

    /// Wraps a curve point.
    pub fn from_point(point: EdwardsAffine) -> Self {
        Self {
            x: point.x,
            y: point.y,
        }
    }

    /// Returns the curve point if the coordinates describe a point in the
    /// prime-order subgroup, `None` otherwise.
    pub fn to_point(&self) -> Option<EdwardsAffine> {
        let point = EdwardsAffine::new_unchecked(self.x, self.y);
        (point.is_on_curve()
            && point.is_in_correct_subgroup_assuming_on_curve()
            && !point.is_zero())
        .then_some(point)
    }

    /// `true` for the placeholder key of an empty account.
    pub fn is_empty(&self) -> bool {
        self.x.is_zero() && self.y.is_zero()
    }

    /// Verifies a signature over `message`.
    pub fn verify(&self, message: Fr, signature: &Signature) -> bool {
        let Some(pk) = self.to_point() else {
            return false;
        };
        if !signature.r.is_on_curve() || !signature.r.is_in_correct_subgroup_assuming_on_curve() {
            return false;
        }
        let e = to_scalar(challenge(&signature.r, self, message));
        let lhs = EdwardsAffine::generator() * signature.s;
        let rhs = signature.r.into_group() + pk * e;
        lhs == rhs
    }
}

/// A BabyJubJub secret key.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(Scalar);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl SecretKey {
    /// Derives a secret key deterministically from arbitrary seed bytes.
    ///
    /// Intended for tests, demos and reproducible fixtures. Use
    /// [`SecretKey::random`] for real keys.
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut counter = 0u32;
        loop {
            let digest = Sha256::new()
                .chain_update(b"zkr/secret-key")
                .chain_update(counter.to_le_bytes())
                .chain_update(seed)
                .finalize();
            let sk = Scalar::from_le_bytes_mod_order(&digest);
            if !sk.is_zero() {
                return Self(sk);
            }
            counter += 1;
        }
    }

    /// Samples a fresh secret key.
    pub fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
        loop {
            let sk = Scalar::rand(rng);
            if !sk.is_zero() {
                return Self(sk);
            }
        }
    }

    /// The corresponding public key `sk·G`.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_point((EdwardsAffine::generator() * self.0).into_affine())
    }

    /// Signs a message (a field element, usually a transaction hash).
    pub fn sign(&self, message: Fr) -> Signature {
        let pk = self.public_key();
        let r = self.nonce(message);
        let big_r = (EdwardsAffine::generator() * r).into_affine();
        let e = to_scalar(challenge(&big_r, &pk, message));
        Signature {
            r: big_r,
            s: r + e * self.0,
        }
    }

    /// Deterministic per-message nonce, in the spirit of RFC 6979.
    fn nonce(&self, message: Fr) -> Scalar {
        let mut counter = 0u32;
        loop {
            let digest = Sha256::new()
                .chain_update(b"zkr/nonce")
                .chain_update(counter.to_le_bytes())
                .chain_update(self.0.into_bigint().to_bytes_le())
                .chain_update(message.into_bigint().to_bytes_le())
                .finalize();
            let r = Scalar::from_le_bytes_mod_order(&digest);
            if !r.is_zero() {
                return r;
            }
            counter += 1;
        }
    }
}

/// A Schnorr signature `(R, s)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Commitment point `R = r·G`.
    pub r: EdwardsAffine,
    /// Response `s = r + e·sk mod l`.
    pub s: Scalar,
}

impl Signature {
    /// The response `s` embedded in the circuit field. `s < l < p`, so the
    /// embedding is exact.
    pub fn s_as_base_field(&self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.s.into_bigint().to_bytes_le())
    }
}

/// Fiat–Shamir challenge `e = Poseidon(R.x, R.y, pk.x, pk.y, m)`.
pub fn challenge(r: &EdwardsAffine, pk: &PublicKey, message: Fr) -> Fr {
    poseidon::hash(Domain::SignatureChallenge, &[r.x, r.y, pk.x, pk.y, message])
}

/// Interprets a circuit field element as a BabyJubJub scalar (reduced mod `l`).
fn to_scalar(e: Fr) -> Scalar {
    Scalar::from_le_bytes_mod_order(&e.into_bigint().to_bytes_le())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::CurveConfig;
    use ark_ed_on_bn254::EdwardsConfig;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    #[test]
    fn generator_is_in_prime_order_subgroup() {
        let g = EdwardsAffine::generator();
        assert!(g.is_on_curve());
        assert!(g.is_in_correct_subgroup_assuming_on_curve());
        assert_eq!(<EdwardsConfig as CurveConfig>::COFACTOR, &[8]);
    }

    #[test]
    fn sign_and_verify() {
        let sk = SecretKey::from_seed(b"alice");
        let pk = sk.public_key();
        let msg = Fr::from(42u64);
        let sig = sk.sign(msg);
        assert!(pk.verify(msg, &sig));
    }

    #[test]
    fn signing_is_deterministic() {
        let sk = SecretKey::from_seed(b"alice");
        assert_eq!(sk.sign(Fr::from(1u64)), sk.sign(Fr::from(1u64)));
        assert_ne!(sk.sign(Fr::from(1u64)), sk.sign(Fr::from(2u64)));
    }

    #[test]
    fn rejects_wrong_message_key_or_signature() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let sk = SecretKey::random(&mut rng);
        let other = SecretKey::random(&mut rng);
        let msg = Fr::from(42u64);
        let sig = sk.sign(msg);

        assert!(!sk.public_key().verify(Fr::from(43u64), &sig));
        assert!(!other.public_key().verify(msg, &sig));

        let mut tampered = sig;
        tampered.s += Scalar::from(1u64);
        assert!(!sk.public_key().verify(msg, &tampered));
    }

    #[test]
    fn empty_key_is_not_a_point() {
        assert!(PublicKey::EMPTY.is_empty());
        assert!(PublicKey::EMPTY.to_point().is_none());
        let sig = SecretKey::from_seed(b"x").sign(Fr::from(1u64));
        assert!(!PublicKey::EMPTY.verify(Fr::from(1u64), &sig));
    }
}
