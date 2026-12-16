use serde::{Deserialize, Serialize};

use crate::params::{MAX_PARAM_VALUE, MIN_OUTPUT_VALUE};

/// The ceiling on `refund_fee`: 1 KAS.
pub const MAX_REFUND_FEE: u64 = 100_000_000;

/// The ceiling on a relative lock: `OP_CHECKSEQUENCEVERIFY` takes a 32-bit window.
pub const MAX_RELATIVE_DAA: u64 = u32::MAX as u64;

/// The floor on `bond` and `gap_value`: 0.5 KAS. A registry output weighs about four times a plain
/// output of the same value in KIP-9 storage mass. At this floor, with every other value at
/// `MIN_OUTPUT_VALUE`, a `register` with a card is the heaviest shape, at about 62% of the storage
/// mass that a transaction can carry.
pub const MIN_REGISTRY_VALUE: u64 = 50_000_000;

/// The first lock time that counts as a timestamp, so every DAA lock stays below it.
pub const LOCK_TIME_THRESHOLD: u64 = 500_000_000_000;

/// Baked into the templates of a migrated registry, so a different set is a different namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// The bare script public key (hex) that receives registration fees. Any script type.
    pub devfund_spk: String,
    /// The bare script public key (hex) of the only party that can set the migration root.
    pub migration_authority_spk: String,
    /// The covenant id (hex) of the registry that this one replaces.
    pub predecessor: String,
    pub fee_1ch: u64,
    pub fee_2ch: u64,
    pub fee_3ch: u64,
    pub fee_4ch: u64,
    pub fee_5plus: u64,
    /// The value of every deed (sompi), freed to the owner at release.
    pub bond: u64,
    /// The value of every gap (sompi).
    pub gap_value: u64,
    /// The least value of a registration commit (sompi).
    pub commit_stake: u64,
    /// The most a commit refund can leave unreturned (sompi).
    pub refund_fee: u64,
    /// The least age of a commit at registration, in DAA.
    pub t_commit: u64,
    /// The first DAA score at which the root can be set.
    pub cutoff_daa: u64,
    /// The least age of a root, in DAA, before the first `migrate`.
    pub review_daa: u64,
    /// The first DAA score at which a registration can run.
    pub open_daa: u64,
}

fn unhex(label: &str, s: &str) -> Result<Vec<u8>, String> {
    let mut v = vec![0u8; s.len() / 2];
    if !s.len().is_multiple_of(2) {
        return Err(format!("{label} is not valid hex"));
    }
    faster_hex::hex_decode(s.as_bytes(), &mut v).map_err(|e| format!("{label} is not valid hex: {e}"))?;
    Ok(v)
}

fn versioned(bare: Vec<u8>) -> Vec<u8> {
    let mut v = vec![0u8, 0u8];
    v.extend(bare);
    v
}

impl Params {
    pub fn validate(&self) -> Result<(), String> {
        for (label, spk) in [("devfund_spk", &self.devfund_spk), ("migration_authority_spk", &self.migration_authority_spk)] {
            if unhex(label, spk)?.is_empty() {
                return Err(format!("{label} is empty"));
            }
        }
        self.predecessor_bytes()?;
        for (label, value) in [
            ("bond", self.bond),
            ("gap_value", self.gap_value),
            ("commit_stake", self.commit_stake),
            ("fee_1ch", self.fee_1ch),
            ("fee_2ch", self.fee_2ch),
            ("fee_3ch", self.fee_3ch),
            ("fee_4ch", self.fee_4ch),
            ("fee_5plus", self.fee_5plus),
        ] {
            if value < MIN_OUTPUT_VALUE {
                return Err(format!("{label} is {value}, below the {MIN_OUTPUT_VALUE} sompi floor of an output"));
            }
            if value > MAX_PARAM_VALUE {
                return Err(format!("{label} is {value}, above the {MAX_PARAM_VALUE} sompi ceiling"));
            }
        }
        for (label, value) in [("bond", self.bond), ("gap_value", self.gap_value)] {
            if value < MIN_REGISTRY_VALUE {
                return Err(format!("{label} is {value}, below the {MIN_REGISTRY_VALUE} sompi floor of a registry output"));
            }
        }
        if self.refund_fee > MAX_REFUND_FEE {
            return Err(format!("refund_fee is {}, above the {MAX_REFUND_FEE} sompi ceiling", self.refund_fee));
        }
        for (label, value) in [("t_commit", self.t_commit), ("review_daa", self.review_daa)] {
            if value > MAX_RELATIVE_DAA {
                return Err(format!("{label} is {value}, above the {MAX_RELATIVE_DAA} window of a relative lock"));
            }
        }
        for (label, value) in [("cutoff_daa", self.cutoff_daa), ("open_daa", self.open_daa)] {
            if value >= LOCK_TIME_THRESHOLD {
                return Err(format!("{label} is {value}, which a lock time reads as a timestamp"));
            }
        }
        if self.open_daa < self.cutoff_daa {
            return Err(format!("open_daa {} comes before cutoff_daa {}", self.open_daa, self.cutoff_daa));
        }
        Ok(())
    }

    pub fn devfund_spk_versioned(&self) -> Result<Vec<u8>, String> {
        Ok(versioned(unhex("devfund_spk", &self.devfund_spk)?))
    }

    pub fn migration_authority_spk_versioned(&self) -> Result<Vec<u8>, String> {
        Ok(versioned(unhex("migration_authority_spk", &self.migration_authority_spk)?))
    }

    pub fn predecessor_bytes(&self) -> Result<[u8; 32], String> {
        unhex("predecessor", &self.predecessor)?.try_into().map_err(|_| "predecessor is not 32 bytes".to_string())
    }

    pub fn fee_for_len(&self, len: usize) -> u64 {
        match len {
            1 => self.fee_1ch,
            2 => self.fee_2ch,
            3 => self.fee_3ch,
            4 => self.fee_4ch,
            _ => self.fee_5plus,
        }
    }

    pub fn fee_for_name(&self, name: &str) -> u64 {
        self.fee_for_len(name.len())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sane() -> Params {
        Params {
            devfund_spk: format!("20{}ac", "11".repeat(32)),
            migration_authority_spk: format!("aa20{}87", "22".repeat(32)),
            predecessor: "33".repeat(32),
            fee_1ch: 399_800_000_000,
            fee_2ch: 199_800_000_000,
            fee_3ch: 99_800_000_000,
            fee_4ch: 24_800_000_000,
            fee_5plus: 3_800_000_000,
            bond: 100_000_000,
            gap_value: 100_000_000,
            commit_stake: 3_800_000_000,
            refund_fee: 10_000_000,
            t_commit: 100,
            cutoff_daa: 1_000,
            review_daa: 432_000,
            open_daa: 865_000,
        }
    }

    #[test]
    fn a_parameter_set_is_range_checked() {
        assert!(sane().validate().is_ok());
        assert!(Params { commit_stake: MIN_OUTPUT_VALUE - 1, ..sane() }.validate().is_err());
        assert!(Params { bond: MIN_REGISTRY_VALUE, gap_value: MIN_REGISTRY_VALUE, ..sane() }.validate().is_ok());
        assert!(Params { bond: MIN_REGISTRY_VALUE - 1, ..sane() }.validate().is_err());
        assert!(Params { gap_value: MIN_REGISTRY_VALUE - 1, ..sane() }.validate().is_err());
        assert!(Params { commit_stake: MAX_PARAM_VALUE + 1, ..sane() }.validate().is_err());
        assert!(Params { refund_fee: MAX_REFUND_FEE + 1, ..sane() }.validate().is_err());
        assert!(Params { t_commit: MAX_RELATIVE_DAA + 1, ..sane() }.validate().is_err());
        assert!(Params { review_daa: MAX_RELATIVE_DAA + 1, ..sane() }.validate().is_err());
        assert!(Params { open_daa: LOCK_TIME_THRESHOLD, ..sane() }.validate().is_err());
        assert!(Params { open_daa: 999, ..sane() }.validate().is_err(), "the opening never precedes the cutoff");
        assert!(Params { predecessor: "33".repeat(31), ..sane() }.validate().is_err());
        assert!(Params { migration_authority_spk: String::new(), ..sane() }.validate().is_err());
    }
}
