//! The registration commit. Every script public key here is versioned, `0x0000 ‖ script`, the form
//! that SPK introspection returns.

use anyhow::{Result, ensure};

use crate::state::OwnerType;

/// The domain of a commitment, `"dotk.name/commit"`.
pub const DOMAIN: [u8; 16] = *b"dotk.name/commit";

/// A commit transaction's payload opens with these four bytes.
pub const COMMIT_MAGIC: [u8; 4] = *b"dotc";
pub const COMMIT_PAYLOAD_VERSION: u8 = 1;
/// The longest `funderSpk` a payload carries, which every address type fits.
pub const MAX_FUNDER_SPK_LEN: usize = 75;

/// `blake3(DOMAIN ‖ name ‖ ownerType ‖ owner ‖ funderSpk ‖ cardHash ‖ salt)`. The owner type is
/// outside the name charset, so the name ends where it starts.
pub fn commitment(
    name: &str,
    owner_type: OwnerType,
    owner: &[u8; 32],
    funder_spk: &[u8],
    card_hash: &[u8; 32],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(16 + name.len() + 1 + 32 + funder_spk.len() + 64);
    buf.extend_from_slice(&DOMAIN);
    buf.extend_from_slice(name.as_bytes());
    buf.push(owner_type as u8);
    buf.extend_from_slice(owner);
    buf.extend_from_slice(funder_spk);
    buf.extend_from_slice(card_hash);
    buf.extend_from_slice(salt);
    crate::blake3_32(&buf)
}

pub fn funder_hash(funder_spk: &[u8]) -> [u8; 32] {
    crate::blake3_32(funder_spk)
}

/// `blake3(spk ‖ value as 8 bytes little-endian)` of the card output that a register mints.
pub fn card_hash(value: u64, versioned_spk: &[u8]) -> [u8; 32] {
    let mut buf = versioned_spk.to_vec();
    buf.extend_from_slice(&value.to_le_bytes());
    crate::blake3_32(&buf)
}

/// The versioned script public key that pays an owner, or `None` for a covenant id. A register
/// carries a card only when its funder pays from this script.
pub fn owner_spk(owner_type: OwnerType, owner: &[u8; 32]) -> Option<Vec<u8>> {
    let mut spk = vec![0u8, 0u8];
    match owner_type {
        OwnerType::Pubkey => {
            spk.push(0x20);
            spk.extend_from_slice(owner);
            spk.push(0xac);
        }
        OwnerType::P2pkEcdsaEven | OwnerType::P2pkEcdsaOdd => {
            spk.push(0x21);
            spk.extend_from_slice(&owner_type.compressed_key(owner)?);
            spk.push(0xab);
        }
        OwnerType::ScriptHash => {
            spk.extend_from_slice(&[0xaa, 0x20]);
            spk.extend_from_slice(owner);
            spk.push(0x87);
        }
        OwnerType::CovenantId => return None,
    }
    Some(spk)
}

/// The commitment and `funderSpk`, from which any wallet rebuilds the commit's script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitPayload {
    pub commitment: [u8; 32],
    pub funder_spk: Vec<u8>,
}

impl CommitPayload {
    /// `magic ‖ version ‖ commitment ‖ len8(funderSpk) ‖ funderSpk`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            !self.funder_spk.is_empty() && self.funder_spk.len() <= MAX_FUNDER_SPK_LEN,
            "a funder script is 1 to {MAX_FUNDER_SPK_LEN} bytes, got {}",
            self.funder_spk.len()
        );
        let mut out = Vec::with_capacity(4 + 1 + 32 + 1 + self.funder_spk.len());
        out.extend_from_slice(&COMMIT_MAGIC);
        out.push(COMMIT_PAYLOAD_VERSION);
        out.extend_from_slice(&self.commitment);
        out.push(self.funder_spk.len() as u8);
        out.extend_from_slice(&self.funder_spk);
        Ok(out)
    }

    /// `None` without the commit magic. Bytes after `funderSpk` make the payload malformed.
    pub fn decode(payload: &[u8]) -> Result<Option<Self>> {
        if payload.len() < 5 || payload[..4] != COMMIT_MAGIC {
            return Ok(None);
        }
        ensure!(payload[4] == COMMIT_PAYLOAD_VERSION, "commit payload version {} is not {COMMIT_PAYLOAD_VERSION}", payload[4]);
        ensure!(payload.len() >= 38, "commit payload truncated");
        let len = payload[37] as usize;
        ensure!(len > 0 && len <= MAX_FUNDER_SPK_LEN, "a funder script is 1 to {MAX_FUNDER_SPK_LEN} bytes, got {len}");
        ensure!(payload.len() == 38 + len, "commit payload is {} bytes, expected {}", payload.len(), 38 + len);
        Ok(Some(Self { commitment: payload[5..37].try_into().expect("32 bytes"), funder_spk: payload[38..].to_vec() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commitment_binds_every_field() {
        let owner = [5u8; 32];
        let spk = owner_spk(OwnerType::Pubkey, &owner).unwrap();
        let base = commitment("kaspa", OwnerType::Pubkey, &owner, &spk, &[0; 32], &[1; 32]);
        assert_ne!(base, commitment("kaspb", OwnerType::Pubkey, &owner, &spk, &[0; 32], &[1; 32]));
        assert_ne!(base, commitment("kaspa", OwnerType::ScriptHash, &owner, &spk, &[0; 32], &[1; 32]));
        assert_ne!(base, commitment("kaspa", OwnerType::Pubkey, &[6; 32], &spk, &[0; 32], &[1; 32]));
        assert_ne!(base, commitment("kaspa", OwnerType::Pubkey, &owner, &spk[1..], &[0; 32], &[1; 32]));
        assert_ne!(base, commitment("kaspa", OwnerType::Pubkey, &owner, &spk, &[2; 32], &[1; 32]));
        assert_ne!(base, commitment("kaspa", OwnerType::Pubkey, &owner, &spk, &[0; 32], &[3; 32]));
    }

    #[test]
    fn a_payload_round_trips_and_trailing_bytes_are_refused() {
        let p = CommitPayload { commitment: [9; 32], funder_spk: owner_spk(OwnerType::ScriptHash, &[4; 32]).unwrap() };
        let bytes = p.encode().unwrap();
        assert_eq!(CommitPayload::decode(&bytes).unwrap(), Some(p));
        let mut long = bytes.clone();
        long.push(0);
        assert!(CommitPayload::decode(&long).is_err());
        assert_eq!(CommitPayload::decode(b"dotk\x01").unwrap(), None);
        assert_eq!(owner_spk(OwnerType::P2pkEcdsaOdd, &[4; 32]).unwrap()[3], 0x03);
        assert!(owner_spk(OwnerType::CovenantId, &[4; 32]).is_none());
    }
}
