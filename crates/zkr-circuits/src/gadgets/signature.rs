//! In-circuit verification of BabyJubJub Schnorr signatures.

use std::sync::OnceLock;

use ark_ec::AffineRepr;
use ark_ed_on_bn254::{constraints::EdwardsVar, EdwardsAffine, EdwardsProjective};
use ark_ff::{AdditiveGroup, PrimeField};
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use zkr_core::{poseidon::Domain, Fr};

use super::poseidon;

/// Enforces `s·G == R + e·pk` with `e = Poseidon(R.x, R.y, pk.x, pk.y, m)`
/// whenever `enabled` is true.
///
/// `pk` and `r` must have been allocated with the subgroup-checked
/// [`AllocVar`] implementation of [`EdwardsVar`], so that `e·pk` only depends
/// on `e mod l`. `s` is the response embedded in the circuit field.
pub fn verify(
    cs: ConstraintSystemRef<Fr>,
    pk: &EdwardsVar,
    message: &FpVar<Fr>,
    r: &EdwardsVar,
    s: &FpVar<Fr>,
    enabled: &Boolean<Fr>,
) -> Result<(), SynthesisError> {
    let e = poseidon::hash(
        cs,
        Domain::SignatureChallenge,
        &[
            r.x.clone(),
            r.y.clone(),
            pk.x.clone(),
            pk.y.clone(),
            message.clone(),
        ],
    )?;

    // s·G with a fixed base: two bits per lookup against precomputed 2^i·G.
    let mut s_g = EdwardsVar::zero();
    s_g.precomputed_base_scalar_mul_le(s.to_bits_le()?.iter().zip(generator_powers()))?;

    // e·pk with a variable base.
    let e_pk = pk.scalar_mul_le(e.to_bits_le()?.iter())?;

    s_g.conditional_enforce_equal(&(r.clone() + e_pk), enabled)
}

/// `[G, 2G, 4G, …, 2^(n-1)G]` for every bit of a circuit field element.
fn generator_powers() -> &'static [EdwardsProjective] {
    static POWERS: OnceLock<Vec<EdwardsProjective>> = OnceLock::new();
    POWERS.get_or_init(|| {
        let mut current = EdwardsAffine::generator().into_group();
        (0..Fr::MODULUS_BIT_SIZE)
            .map(|_| {
                let power = current;
                current.double_in_place();
                power
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;
    use zkr_core::{signature::Signature, SecretKey};

    fn check(pk: EdwardsAffine, msg: Fr, sig: Signature, enabled: bool) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let pk = EdwardsVar::new_witness(cs.clone(), || Ok(pk)).unwrap();
        let r = EdwardsVar::new_witness(cs.clone(), || Ok(sig.r)).unwrap();
        let s = FpVar::new_witness(cs.clone(), || Ok(sig.s_as_base_field())).unwrap();
        let m = FpVar::new_witness(cs.clone(), || Ok(msg)).unwrap();
        let enabled = Boolean::new_witness(cs.clone(), || Ok(enabled)).unwrap();
        verify(cs.clone(), &pk, &m, &r, &s, &enabled).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn accepts_valid_signature() {
        let sk = SecretKey::from_seed(b"alice");
        let pk = sk.public_key().to_point().unwrap();
        let msg = Fr::from(1234u64);
        assert!(check(pk, msg, sk.sign(msg), true));
    }

    #[test]
    fn rejects_invalid_signature_only_when_enabled() {
        let sk = SecretKey::from_seed(b"alice");
        let other = SecretKey::from_seed(b"mallory");
        let pk = sk.public_key().to_point().unwrap();
        let msg = Fr::from(1234u64);
        let forged = other.sign(msg);
        assert!(!check(pk, msg, forged, true));
        assert!(check(pk, msg, forged, false));
        assert!(!check(pk, msg + Fr::from(1u64), sk.sign(msg), true));
    }
}
