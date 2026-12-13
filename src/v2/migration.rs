//! The migration list: the old registry's ACTIVE names at the cutoff, each under its leaf owner.
//!
//! [`OldRegistry`] replays the old registry's operations in chain order, from its genesis to the
//! last chain block below the cutoff. [`migration_list`] then maps each owner:
//!
//! - A key owner is copied.
//! - A `0x03` owner that is a contract, a proven escrow listing or a name on the exception list,
//!   goes to its seller.
//! - Any other `0x03` owner is copied.
//! - A `0x04` owner goes to its seller.
//!
//! The seller is the last owner in the name's history that is a key owner or a copied `0x03`
//! owner.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::state::{OwnerType, Status};
use crate::watch::RegistryOp;

use super::merkle::{self, Leaf};

/// An owner of a name, and the transaction that set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRecord {
    pub owner_type: OwnerType,
    pub owner: [u8; 32],
    pub txid: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldDeed {
    pub status: Status,
    /// Known from the `activate` on.
    pub name: Option<String>,
    /// Every owner from the `activate` on, oldest first. The last one is the current owner.
    pub history: Vec<OwnerRecord>,
}

/// The deeds of the old registry, keyed by name key, and its gaps as `lo -> hi`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OldRegistry {
    pub deeds: BTreeMap<[u8; 32], OldDeed>,
    pub gaps: BTreeMap<[u8; 32], [u8; 32]>,
    pub genesis_seen: bool,
}

impl OldRegistry {
    /// The genesis gap over the whole keyspace. A replay that never sees it refuses every
    /// split, so a walk that starts too late cannot build a short list.
    pub fn genesis(&mut self) -> Result<(), String> {
        if self.genesis_seen {
            return Err("the old registry's genesis appears twice".to_string());
        }
        self.genesis_seen = true;
        self.gaps.insert(crate::registry::KEY_MIN, crate::registry::KEY_MAX);
        Ok(())
    }

    fn take_gap(&mut self, txid: &[u8; 32], lo: &[u8; 32], hi: &[u8; 32]) -> Result<(), String> {
        match self.gaps.get(lo) {
            Some(h) if h == hi => {
                self.gaps.remove(lo);
                Ok(())
            }
            _ => Err(format!("transaction {} spends gap ({}, {}) that the replay does not hold", hex(txid), hex(lo), hex(hi))),
        }
    }

    /// Applies one operation that the old registry's lineage accepted. The replay starts at the
    /// genesis, so an operation on a deed it does not hold means the history is incomplete.
    pub fn apply(&mut self, txid: [u8; 32], op: &RegistryOp) -> Result<(), String> {
        let missing = |key: &[u8; 32]| format!("transaction {} spends deed {} that the replay never saw", hex(&txid), hex(key));
        match op {
            RegistryOp::Split { gap, new_key, .. } => {
                if self.deeds.contains_key(new_key) {
                    return Err(format!("transaction {} mints deed {} twice", hex(&txid), hex(new_key)));
                }
                self.take_gap(&txid, &gap.lo, &gap.hi)?;
                self.gaps.insert(gap.lo, *new_key);
                self.gaps.insert(*new_key, gap.hi);
                self.deeds.insert(*new_key, OldDeed { status: Status::Pending, name: None, history: vec![] });
            }
            RegistryOp::Activate { spent, name, owner_type, owner } => {
                let deed = self.deeds.get_mut(&spent.key).ok_or_else(|| missing(&spent.key))?;
                if deed.status != Status::Pending {
                    return Err(format!("transaction {} activates the ACTIVE deed {name}", hex(&txid)));
                }
                deed.status = Status::Active;
                deed.name = Some(name.clone());
                deed.history = vec![OwnerRecord { owner_type: *owner_type, owner: *owner, txid }];
            }
            RegistryOp::Transfer { spent, new_owner_type, new_owner } => {
                let deed = self.deeds.get_mut(&spent.key).ok_or_else(|| missing(&spent.key))?;
                if deed.status != Status::Active {
                    return Err(format!("transaction {} transfers a PENDING deed", hex(&txid)));
                }
                deed.history.push(OwnerRecord { owner_type: *new_owner_type, owner: *new_owner, txid });
            }
            RegistryOp::Release { pred, dying, succ } | RegistryOp::Evict { pred, dying, succ } => {
                self.deeds.remove(&dying.key).ok_or_else(|| missing(&dying.key))?;
                self.take_gap(&txid, &pred.lo, &pred.hi)?;
                self.take_gap(&txid, &succ.lo, &succ.hi)?;
                self.gaps.insert(pred.lo, succ.hi);
            }
        }
        Ok(())
    }

    /// The `0x03` owners of ACTIVE names, which a person reviews for the exception list.
    pub fn script_hash_owners(&self) -> BTreeSet<[u8; 32]> {
        self.deeds
            .values()
            .filter(|d| d.status == Status::Active)
            .filter_map(|d| d.history.last())
            .filter(|r| r.owner_type == OwnerType::ScriptHash)
            .map(|r| r.owner)
            .collect()
    }
}

/// A leaf, and for a name returned to its seller the transaction that moved it to the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migrated {
    pub leaf: Leaf,
    pub moved_by: Option<[u8; 32]>,
}

fn copied(r: &OwnerRecord, contracts: &BTreeSet<[u8; 32]>) -> bool {
    match r.owner_type {
        OwnerType::Pubkey | OwnerType::P2pkEcdsaEven | OwnerType::P2pkEcdsaOdd => true,
        OwnerType::ScriptHash => !contracts.contains(&r.owner),
        OwnerType::CovenantId => false,
    }
}

/// The leaves in key order. `contracts` holds the `0x03` owners that are proven escrow listings or
/// on the exception list. A name that cannot migrate refuses the whole list, because one leaf that
/// cannot migrate stops the frontier for good.
pub fn migration_list(old: &OldRegistry, contracts: &BTreeSet<[u8; 32]>) -> Result<Vec<Migrated>, String> {
    let mut out = Vec::new();
    for (key, deed) in &old.deeds {
        if deed.status != Status::Active {
            continue;
        }
        let name = deed.name.as_deref().ok_or_else(|| format!("the ACTIVE deed {} has no name", hex(key)))?;
        if crate::names::key_of(name) != *key {
            return Err(format!("{name} does not hash to its deed's key"));
        }
        let current = deed.history.last().ok_or_else(|| format!("{name} has no owner"))?;
        let (owner, moved_by) = if copied(current, contracts) {
            (current, None)
        } else {
            let at = deed
                .history
                .iter()
                .rposition(|r| copied(r, contracts))
                .ok_or_else(|| format!("{name} is held by a contract and its history shows no seller"))?;
            (&deed.history[at], Some(deed.history[at + 1].txid))
        };
        let leaf = Leaf::new(name, owner.owner_type, owner.owner).map_err(|e| format!("{name}: {e}"))?;
        out.push(Migrated { leaf, moved_by });
    }
    if out.is_empty() {
        return Err("the old registry holds no ACTIVE name, and an empty list has no root".to_string());
    }
    if out.len() as u64 > merkle::MAX_LEAVES {
        return Err(format!("{} names is more than the {} a proof can reach", out.len(), merkle::MAX_LEAVES));
    }
    out.sort_by_key(|m| m.leaf.key());
    Ok(out)
}

fn hex(b: &[u8]) -> String {
    faster_hex::hex_string(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{key_of, padded_name};
    use crate::state::{DeedState, GapState, ZERO32};

    fn txid(b: u8) -> [u8; 32] {
        [b; 32]
    }

    struct Chain {
        old: OldRegistry,
        n: u8,
    }

    impl Chain {
        fn new() -> Self {
            let mut old = OldRegistry::default();
            old.genesis().unwrap();
            Self { old, n: 0 }
        }

        fn covering(&self, key: &[u8; 32]) -> GapState {
            let (lo, hi) = self.old.gaps.iter().find(|(lo, hi)| *lo < key && key < *hi).unwrap();
            GapState { lo: *lo, hi: *hi }
        }

        fn around(&self, key: &[u8; 32]) -> (GapState, GapState) {
            let (lo, _) = self.old.gaps.iter().find(|(_, hi)| *hi == key).unwrap();
            let hi = self.old.gaps[key];
            (GapState { lo: *lo, hi: *key }, GapState { lo: *key, hi })
        }

        fn tx(&mut self) -> [u8; 32] {
            self.n += 1;
            txid(self.n)
        }

        fn split(&mut self, name: &str) {
            let t = self.tx();
            let gap = self.covering(&key_of(name));
            self.old.apply(t, &RegistryOp::Split { gap, new_key: key_of(name), claim: [1; 32] }).unwrap();
        }

        fn activate(&mut self, name: &str, owner_type: OwnerType, owner: [u8; 32]) {
            self.split(name);
            let t = self.tx();
            let spent = DeedState::pending(key_of(name), [1; 32]);
            self.old.apply(t, &RegistryOp::Activate { spent, name: name.into(), owner_type, owner }).unwrap();
        }

        fn transfer(&mut self, name: &str, new_owner_type: OwnerType, new_owner: [u8; 32]) -> [u8; 32] {
            let t = self.tx();
            let spent = DeedState::active(key_of(name), OwnerType::Pubkey, [0; 32], padded_name(name));
            self.old.apply(t, &RegistryOp::Transfer { spent, new_owner_type, new_owner }).unwrap();
            t
        }

        fn leaf(&self, name: &str, contracts: &BTreeSet<[u8; 32]>) -> Migrated {
            migration_list(&self.old, contracts).unwrap().into_iter().find(|m| m.leaf.name == name).unwrap()
        }
    }

    const ALICE: [u8; 32] = [0xa1; 32];
    const BOB: [u8; 32] = [0xb0; 32];
    const ESCROW: [u8; 32] = [0xe5; 32];
    const VAULT: [u8; 32] = [0x7a; 32];
    const KASPIRE: [u8; 32] = [0x4c; 32];

    #[test]
    fn a_key_owner_of_every_scheme_is_copied() {
        let mut c = Chain::new();
        for (name, ot) in [("schnorr", OwnerType::Pubkey), ("even", OwnerType::P2pkEcdsaEven), ("odd", OwnerType::P2pkEcdsaOdd)] {
            c.activate(name, ot, ALICE);
            let m = c.leaf(name, &BTreeSet::new());
            assert_eq!((m.leaf.owner_type, m.leaf.owner, m.moved_by), (ot, ALICE, None), "{name}");
        }
    }

    #[test]
    fn a_script_hash_owner_off_the_contract_set_is_copied() {
        let mut c = Chain::new();
        c.activate("vault", OwnerType::Pubkey, ALICE);
        c.transfer("vault", OwnerType::ScriptHash, VAULT);
        let m = c.leaf("vault", &BTreeSet::from([ESCROW]));
        assert_eq!((m.leaf.owner_type, m.leaf.owner, m.moved_by), (OwnerType::ScriptHash, VAULT, None));
    }

    #[test]
    fn a_listing_returns_to_its_seller() {
        let mut c = Chain::new();
        c.activate("listed", OwnerType::P2pkEcdsaOdd, ALICE);
        let listing = c.transfer("listed", OwnerType::ScriptHash, ESCROW);
        let m = c.leaf("listed", &BTreeSet::from([ESCROW]));
        assert_eq!((m.leaf.owner_type, m.leaf.owner, m.moved_by), (OwnerType::P2pkEcdsaOdd, ALICE, Some(listing)));
    }

    #[test]
    fn an_exception_list_owner_returns_to_a_copied_script_hash_seller() {
        let mut c = Chain::new();
        c.activate("held", OwnerType::Pubkey, ALICE);
        c.transfer("held", OwnerType::ScriptHash, VAULT);
        let moved = c.transfer("held", OwnerType::ScriptHash, KASPIRE);
        let m = c.leaf("held", &BTreeSet::from([KASPIRE]));
        assert_eq!((m.leaf.owner_type, m.leaf.owner, m.moved_by), (OwnerType::ScriptHash, VAULT, Some(moved)));
    }

    #[test]
    fn a_covenant_id_owner_returns_to_the_last_seller_after_a_resale() {
        let mut c = Chain::new();
        c.activate("resold", OwnerType::Pubkey, ALICE);
        c.transfer("resold", OwnerType::ScriptHash, ESCROW);
        c.transfer("resold", OwnerType::Pubkey, BOB);
        let moved = c.transfer("resold", OwnerType::CovenantId, KASPIRE);
        let m = c.leaf("resold", &BTreeSet::from([ESCROW]));
        assert_eq!((m.leaf.owner_type, m.leaf.owner, m.moved_by), (OwnerType::Pubkey, BOB, Some(moved)));
    }

    #[test]
    fn pending_and_released_deeds_are_left_out_and_the_list_is_sorted() {
        let mut c = Chain::new();
        for name in ["zeta", "alpha", "mid", "gone"] {
            c.activate(name, OwnerType::Pubkey, ALICE);
        }
        c.split("pending");
        let t = c.tx();
        let dying = DeedState::active(key_of("gone"), OwnerType::Pubkey, ALICE, padded_name("gone"));
        let (pred, succ) = c.around(&key_of("gone"));
        c.old.apply(t, &RegistryOp::Release { pred, dying, succ }).unwrap();
        assert!(c.old.gaps.values().all(|hi| *hi != key_of("gone")), "the release merged the two gaps");
        let list = migration_list(&c.old, &BTreeSet::new()).unwrap();
        let names: BTreeSet<&str> = list.iter().map(|m| m.leaf.name.as_str()).collect();
        assert_eq!(names, BTreeSet::from(["zeta", "alpha", "mid"]));
        assert!(list.windows(2).all(|w| w[0].leaf.key() < w[1].leaf.key()));
    }

    #[test]
    fn a_name_that_cannot_migrate_refuses_the_list() {
        let mut c = Chain::new();
        c.split("pending");
        assert!(migration_list(&c.old, &BTreeSet::new()).unwrap_err().contains("no ACTIVE name"));

        let mut c = Chain::new();
        c.activate("ok", OwnerType::Pubkey, ALICE);
        c.old.deeds.get_mut(&key_of("ok")).unwrap().history[0] =
            OwnerRecord { owner_type: OwnerType::CovenantId, owner: KASPIRE, txid: [9; 32] };
        assert!(migration_list(&c.old, &BTreeSet::new()).unwrap_err().contains("no seller"));

        let mut c = Chain::new();
        c.activate("zero", OwnerType::Pubkey, ZERO32);
        assert!(migration_list(&c.old, &BTreeSet::new()).unwrap_err().contains("zero"));
    }

    #[test]
    fn a_replay_with_a_gap_in_its_history_is_refused() {
        let mut old = OldRegistry::default();
        let spent = DeedState::active(key_of("late"), OwnerType::Pubkey, ALICE, padded_name("late"));
        let op = RegistryOp::Transfer { spent, new_owner_type: OwnerType::Pubkey, new_owner: BOB };
        assert!(old.apply([1; 32], &op).unwrap_err().contains("never saw"));
    }

    #[test]
    fn a_replay_that_starts_after_the_genesis_or_splits_an_unknown_gap_is_refused() {
        let whole = GapState { lo: ZERO32, hi: [0xff; 32] };
        let split = RegistryOp::Split { gap: whole, new_key: key_of("early"), claim: [1; 32] };
        let mut late = OldRegistry::default();
        assert!(late.apply([1; 32], &split).unwrap_err().contains("does not hold"));

        let mut c = Chain::new();
        c.activate("early", OwnerType::Pubkey, ALICE);
        let stale = RegistryOp::Split { gap: whole, new_key: key_of("other"), claim: [1; 32] };
        assert!(c.old.apply([2; 32], &stale).unwrap_err().contains("does not hold"));
        assert!(c.old.genesis().is_err(), "a second genesis is refused");
    }
}
