//! Turns a `TxIntent` into a consensus transaction. Card inputs, funding and a minted card follow the
//! protocol inputs and outputs, where no covenant looks. Change follows them too, unless the intent
//! places it at the index its covenant leaves free.

use anyhow::{Result, ensure};
use kaspa_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
use kaspa_consensus_core::tx::{CovenantBinding, ScriptPublicKey, Transaction, TransactionInput, TransactionOutput, UtxoEntry};
use serde::{Deserialize, Serialize};

use crate::cards::{CARD_MAGIC, CARD_VALUE, CardInput, CardPlan, encode_payload};
use crate::intents::{Outpoint, TxIntent, budgets};

/// Change below this folds into the fee instead of becoming an output, unless the intent places it.
pub const DUST_SOMPI: u64 = 100_000;

/// The most network fee any transaction built here can pay: 5 KAS. A constant, so no configuration
/// can loosen it, because a node's feerate estimate is unvalidated.
pub const MAX_FEE_SOMPI: u64 = 500_000_000;

/// The prefix of a shortfall error, the one failure a caller fixes by funding.
pub const INSUFFICIENT_FUNDING: &str = "insufficient funding";

/// The prefix of a fee-ceiling refusal.
pub const FEE_CEILING: &str = "fee-ceiling";

/// The prefix of a refusal over a per-transaction mass limit. A small change output is the usual cause.
pub const MASS_CEILING: &str = "mass-ceiling";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundingUtxo {
    pub outpoint: Outpoint,
    pub value: u64,
    /// The owner's P2PK script (hex, no version prefix).
    pub spk: String,
}

pub struct AssembledTx {
    pub tx: Transaction,
    pub entries: Vec<UtxoEntry>,
    /// Funding inputs that still need signatures.
    pub unsigned_inputs: Vec<usize>,
    pub covenant_inputs: Vec<usize>,
    /// Swept card inputs, each with a placeholder for the spender's signature.
    pub card_inputs: Vec<usize>,
    /// The change output's (index, value), if one was added.
    pub change: Option<(u32, u64)>,
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    let mut v = vec![0u8; s.len() / 2];
    faster_hex::hex_decode(s.as_bytes(), &mut v)?;
    Ok(v)
}

fn push_protocol_input(
    inputs: &mut Vec<TransactionInput>,
    entries: &mut Vec<UtxoEntry>,
    input: &crate::intents::IntentInput,
) -> Result<()> {
    inputs.push(TransactionInput::new_with_compute_budget(
        input.outpoint.to_consensus()?,
        unhex(&input.sig_script)?,
        input.sequence,
        input.compute_budget,
    ));
    entries.push(UtxoEntry::new(
        input.value,
        ScriptPublicKey::from_vec(0, unhex(&input.spk)?),
        0,
        false,
        input.utxo_covenant_id.as_ref().map(|c| c.parse()).transpose()?,
    ));
    Ok(())
}

/// Assembles an intent with funding and change, and refuses change that no input signs. A covenant
/// pins only its own outputs, so only a `SIGHASH_ALL` signature on some input commits to change.
/// `fee` is in sompi, and change above dust goes to `change_spk` (hex).
pub fn assemble(intent: &TxIntent, funding: &[FundingUtxo], change_spk: &str, fee: u64) -> Result<AssembledTx> {
    assemble_with_cards(intent, &CardPlan::default(), funding, change_spk, fee)
}

/// [`assemble`] with cards. Only a `transfer` can mint, because a card must be output 1. A swept card
/// signs with `SIGHASH_ALL`, so it discharges the change duty.
pub fn assemble_with_cards(
    intent: &TxIntent,
    cards: &CardPlan,
    funding: &[FundingUtxo],
    change_spk: &str,
    fee: u64,
) -> Result<AssembledTx> {
    ensure!(cards.mint.is_none() || intent.kind == "transfer", "a card is minted in a transfer, never in a {}", intent.kind);
    ensure!(
        cards.mint.is_none() || intent.outputs.len() == 1,
        "a card is output 1, and this {} pins {} outputs of its own",
        intent.kind,
        intent.outputs.len()
    );
    // The deed's state holds its owner, so the continuation pays to the spent deed's script exactly
    // when the owner stays (rule 6 of `cards::verify_owner_kept`).
    ensure!(
        cards.mint.is_none() || intent.inputs.first().is_some_and(|deed| deed.spk == intent.outputs[0].spk),
        "a card is minted only in a transfer that keeps the owner, and this transfer moves the name to another one"
    );
    assemble_with_change_duty(intent, cards, funding, change_spk, fee, &[])
}

/// [`assemble`] with a transaction payload. Every sighash covers the payload, so a signer commits
/// to it. A payload under the card magic is a card's, and a card is minted through a [`CardPlan`].
pub fn assemble_with_payload(
    intent: &TxIntent,
    funding: &[FundingUtxo],
    change_spk: &str,
    fee: u64,
    payload: &[u8],
) -> Result<AssembledTx> {
    ensure!(!payload.starts_with(&CARD_MAGIC), "a payload under the card magic is a card, and a card is minted through its plan");
    assemble_with_change_duty(intent, &CardPlan::default(), funding, change_spk, fee, payload)
}

fn assemble_with_change_duty(
    intent: &TxIntent,
    cards: &CardPlan,
    funding: &[FundingUtxo],
    change_spk: &str,
    fee: u64,
    payload: &[u8],
) -> Result<AssembledTx> {
    let assembled = build(intent, cards, funding, change_spk, fee, payload)?;
    // Not in `build`, because `assemble_unfunded_evict` is the one sanctioned waiver.
    ensure!(
        !funding.is_empty() || !cards.sweep.is_empty() || assembled.change.is_none(),
        "refusing to build a {} whose {} sompi of change no input signs: signature scripts are \
         outside the sighash, so nothing commits to that output and anyone who wins the txid \
         conflict re-points it. Fund it with one signed input, however small.",
        intent.kind,
        assembled.change.map(|(_, value)| value).unwrap_or_default()
    );
    Ok(assembled)
}

/// The one way past the change duty. The payout is a bearer value that any mempool watcher can
/// re-point. Only `evict` gets it, because `merge` pins the merged gap, so a rewrite changes only who
/// takes a bounty nobody was owed.
pub fn assemble_unfunded_evict(intent: &TxIntent, payout_spk: &str, fee: u64) -> Result<AssembledTx> {
    ensure!(intent.kind == "evict", "only an evict may be built unfunded, never a {}", intent.kind);
    ensure!(intent.change_index.is_none(), "an unfunded evict pays its bounty last and never places it");
    build(intent, &CardPlan::default(), &[], payout_spk, fee, &[])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amount {
    Exact(u64),
    All,
}

/// What leaves the wallet: input value that no output carries. Folded dust change makes this
/// exceed the named fee, so this is what [`MAX_FEE_SOMPI`] must bound.
fn paid_out(entries: &[UtxoEntry], tx: &Transaction) -> Result<u64> {
    let total_in = total(entries.iter().map(|e| e.amount), "the input values")?;
    let total_out = total(tx.outputs.iter().map(|o| o.value), "the output values")?;
    Ok(total_in.saturating_sub(total_out))
}

/// Values come from a node and from callers, so a sum past `u64::MAX` is a named error.
fn total(values: impl IntoIterator<Item = u64>, what: &str) -> Result<u64> {
    values.into_iter().try_fold(0u64, |acc, v| acc.checked_add(v)).ok_or_else(|| anyhow::anyhow!("{what} overflow u64"))
}

fn refuse_over_ceiling(kind: &str, entries: &[UtxoEntry], tx: &Transaction) -> Result<()> {
    let paid = paid_out(entries, tx)?;
    ensure!(
        paid <= MAX_FEE_SOMPI,
        "{FEE_CEILING}: refusing to build a {kind} paying {paid} sompi, over the {MAX_FEE_SOMPI} sompi ceiling"
    );
    Ok(())
}

/// A payment from the wallet, with the remainder back to `change_spk` for [`Amount::Exact`]. Every
/// input is the wallet's own signed coin.
pub fn assemble_payment(funding: &[FundingUtxo], dest_spk: &str, amount: Amount, change_spk: &str, fee: u64) -> Result<AssembledTx> {
    ensure!(!funding.is_empty(), "a payment needs a coin to pay from");
    ensure!(fee <= MAX_FEE_SOMPI, "{FEE_CEILING}: refusing to build a payment paying {fee} sompi in network fee");
    let mut inputs = Vec::new();
    let mut entries = Vec::new();
    let mut unsigned_inputs = Vec::new();
    for f in funding {
        unsigned_inputs.push(inputs.len());
        inputs.push(TransactionInput::new_with_compute_budget(f.outpoint.to_consensus()?, vec![], 0, budgets::FUNDING));
        entries.push(UtxoEntry::new(f.value, ScriptPublicKey::from_vec(0, unhex(&f.spk)?), 0, false, None));
    }
    let total_in = total(entries.iter().map(|e| e.amount), "the input values")?;
    let paid = match amount {
        Amount::Exact(value) => value,
        // Saturating, so an underfunded drain reports the shortfall instead of a wrapped amount.
        Amount::All => total_in.saturating_sub(fee),
    };
    ensure!(
        paid >= crate::params::MIN_OUTPUT_VALUE,
        "a payment of {paid} sompi is below the {} sompi floor an output must clear",
        crate::params::MIN_OUTPUT_VALUE
    );
    let needed = total([paid, fee], "the payment and its fee")?;
    ensure!(total_in >= needed, "{INSUFFICIENT_FUNDING}: the coins hold {total_in}, the payment is {paid} + fee {fee}");
    let mut outputs =
        vec![TransactionOutput { value: paid, script_public_key: ScriptPublicKey::from_vec(0, unhex(dest_spk)?), covenant: None }];
    let change = total_in - paid - fee;
    let mut change_info = None;
    if change >= DUST_SOMPI {
        change_info = Some((outputs.len() as u32, change));
        outputs.push(TransactionOutput {
            value: change,
            script_public_key: ScriptPublicKey::from_vec(0, unhex(change_spk)?),
            covenant: None,
        });
    }
    let tx = Transaction::new(1, inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    refuse_over_ceiling("payment", &entries, &tx)?;
    Ok(AssembledTx { tx, entries, unsigned_inputs, covenant_inputs: vec![], card_inputs: vec![], change: change_info })
}

/// A standalone sweep of cards, paying `dest_spk` what they hold less the fee.
pub fn assemble_sweep(sweep: &[CardInput], dest_spk: &str, fee: u64) -> Result<AssembledTx> {
    ensure!(!sweep.is_empty(), "a sweep needs a card to sweep");
    ensure!(fee <= MAX_FEE_SOMPI, "{FEE_CEILING}: refusing to build a sweep paying {fee} sompi in network fee");
    let mut inputs = Vec::new();
    let mut entries = Vec::new();
    for card in sweep {
        push_card_input(&mut inputs, &mut entries, card)?;
    }
    let total_in = total(entries.iter().map(|e| e.amount), "the input values")?;
    // A lone output is cheap in storage mass at any value, so this floor is policy.
    ensure!(total_in >= fee + crate::params::MIN_OUTPUT_VALUE, "{INSUFFICIENT_FUNDING}: the cards hold {total_in}, the fee is {fee}");
    let outputs = vec![TransactionOutput {
        value: total_in - fee,
        script_public_key: ScriptPublicKey::from_vec(0, unhex(dest_spk)?),
        covenant: None,
    }];
    let card_inputs: Vec<usize> = (0..sweep.len()).collect();
    let tx = Transaction::new(1, inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    refuse_over_ceiling("sweep", &entries, &tx)?;
    Ok(AssembledTx { tx, entries, unsigned_inputs: vec![], covenant_inputs: vec![], card_inputs, change: Some((0, total_in - fee)) })
}

fn push_card_input(inputs: &mut Vec<TransactionInput>, entries: &mut Vec<UtxoEntry>, card: &CardInput) -> Result<()> {
    ensure!(card.state.spender_type.needs_signature(), "a card whose spender is a script hash is swept by its own transaction");
    inputs.push(TransactionInput::new_with_compute_budget(
        card.outpoint.to_consensus()?,
        card.state.sweep_sig_script(None),
        0,
        budgets::FUNDING,
    ));
    entries.push(UtxoEntry::new(card.value, ScriptPublicKey::from_vec(0, card.state.spk()), 0, false, None));
    Ok(())
}

fn build(
    intent: &TxIntent,
    cards: &CardPlan,
    funding: &[FundingUtxo],
    change_spk: &str,
    fee: u64,
    payload: &[u8],
) -> Result<AssembledTx> {
    ensure!(cards.mint.is_none() || intent.change_index.is_none(), "a {} with a placed change mints no card", intent.kind);
    // A placed change shifts the outputs after it, and a pending output names its index before the shift.
    ensure!(
        intent.pending_output_index.is_none() || intent.change_index.is_none(),
        "a {} with a pending output places no change",
        intent.kind
    );
    if let Some(index) = intent.change_index {
        ensure!(
            index as usize <= intent.outputs.len(),
            "a {} places its change at {index}, past its {} outputs",
            intent.kind,
            intent.outputs.len()
        );
    }
    ensure!(
        cards.mint.is_none() || payload.is_empty(),
        "a mint writes the payload, so a {} with a card carries no other",
        intent.kind
    );
    // In `build`, so the unfunded evict is covered too.
    ensure!(
        fee <= MAX_FEE_SOMPI,
        "{FEE_CEILING}: refusing to build a {} paying {fee} sompi in network fee, over the {MAX_FEE_SOMPI} \
         sompi ceiling. The fee is the node's feerate estimate times this transaction's mass, so a node \
         overstating the estimate is what sets a number like this. Nothing is wrong with the wallet or \
         the funds.",
        intent.kind
    );
    let mut inputs = Vec::new();
    let mut entries = Vec::new();
    for input in &intent.inputs {
        push_protocol_input(&mut inputs, &mut entries, input)?;
    }

    let mut card_inputs = Vec::new();
    for card in &cards.sweep {
        card_inputs.push(inputs.len());
        push_card_input(&mut inputs, &mut entries, card)?;
    }

    let mut unsigned_inputs = Vec::new();
    for f in funding {
        unsigned_inputs.push(inputs.len());
        inputs.push(TransactionInput::new_with_compute_budget(f.outpoint.to_consensus()?, vec![], 0, budgets::FUNDING));
        entries.push(UtxoEntry::new(f.value, ScriptPublicKey::from_vec(0, unhex(&f.spk)?), 0, false, None));
    }

    let mut outputs: Vec<TransactionOutput> = Vec::new();
    for o in &intent.outputs {
        outputs.push(TransactionOutput {
            value: o.value,
            script_public_key: ScriptPublicKey::from_vec(0, unhex(&o.spk)?),
            covenant: o
                .covenant
                .as_ref()
                .map(|c| -> Result<CovenantBinding> {
                    Ok(CovenantBinding { covenant_id: c.covenant_id.parse()?, authorizing_input: u16::try_from(c.authorizing_input)? })
                })
                .transpose()?,
        });
    }
    if let Some(mint) = &cards.mint {
        // A deserialized mint skips `CardMint::for_deed`, and an off-curve spender locks the card.
        crate::address::check_payload(mint.state.spender_type, &mint.state.spender)
            .map_err(|e| anyhow::anyhow!("card spender: {e}"))?;
        outputs.push(TransactionOutput {
            value: CARD_VALUE,
            script_public_key: ScriptPublicKey::from_vec(0, mint.state.spk()),
            covenant: None,
        });
    }
    let payload = match &cards.mint {
        Some(mint) => encode_payload(Some(mint))?,
        None => payload.to_vec(),
    };

    let total_in = total(entries.iter().map(|e| e.amount), "the input values")?;
    let total_out = total(outputs.iter().map(|o| o.value), "the output values")?;
    let needed = total([total_out, fee], "the outputs and the fee")?;
    ensure!(total_in >= needed, "{INSUFFICIENT_FUNDING}: in {total_in}, out {total_out} + fee {fee}");
    let change = total_in - total_out - fee;
    let mut change_info = None;
    match intent.change_index {
        None if change >= DUST_SOMPI => {
            change_info = Some((outputs.len() as u32, change));
            outputs.push(TransactionOutput {
                value: change,
                script_public_key: ScriptPublicKey::from_vec(0, unhex(change_spk)?),
                covenant: None,
            });
        }
        None => {}
        // A placed change is an output the covenant requires, so it never folds into the fee.
        Some(index) => {
            ensure!(
                change >= crate::params::MIN_OUTPUT_VALUE,
                "{INSUFFICIENT_FUNDING}: the change of this {} at output {index} is {change}, below the {} sompi floor",
                intent.kind,
                crate::params::MIN_OUTPUT_VALUE
            );
            change_info = Some((index, change));
            outputs.insert(
                index as usize,
                TransactionOutput {
                    value: change,
                    script_public_key: ScriptPublicKey::from_vec(0, unhex(change_spk)?),
                    covenant: None,
                },
            );
        }
    }

    let covenant_inputs: Vec<usize> = (0..intent.inputs.len()).collect();
    let tx = Transaction::new(1, inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, payload);
    refuse_over_ceiling(&intent.kind, &entries, &tx)?;
    Ok(AssembledTx { tx, entries, unsigned_inputs, covenant_inputs, card_inputs, change: change_info })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{self, owner};
    use crate::intents::{activate_intent, evict_intent, release_intent, split_intent, transfer_intent};
    use crate::state::OwnerType;

    const SPK: &str = "2022222222222222222222222222222222222222222222222222222222222222222222ac";

    fn coin(b: u8, value: u64) -> FundingUtxo {
        FundingUtxo { outpoint: fixture::outpoint(b), value, spk: SPK.into() }
    }

    /// Unsigned change is a bearer value, whatever the kind. Only an evict can waive that.
    #[test]
    fn an_unsigned_change_output_is_never_built() {
        let t = fixture::templates();
        let (pred, active, succ) = fixture::active(&t, "kaspa");
        let (_, pending, _) = fixture::pending(&t, "kaspa");
        let intents = [
            transfer_intent(&t, &active, OwnerType::ScriptHash, &[6u8; 32], 0).unwrap(),
            release_intent(&t, &pred, &active, &succ, 0).unwrap(),
            evict_intent(&t, &pred, &pending, &succ).unwrap(),
            activate_intent(&t, &pending, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap(),
        ];
        let funded = [coin(0xf0, 10 * 100_000_000)];
        for intent in &intents {
            let why = assemble(intent, &[], SPK, 100_000).err().unwrap().to_string();
            let short = matches!(intent.kind.as_str(), "transfer" | "activate");
            assert!(why.contains(if short { INSUFFICIENT_FUNDING } else { "nothing commits to that output" }), "{why}");
            let asm = assemble(intent, &funded, SPK, 100_000).unwrap();
            assert_eq!(asm.unsigned_inputs, vec![intent.inputs.len()], "funding follows the protocol inputs");

            let unfunded = assemble_unfunded_evict(intent, SPK, 100_000);
            if intent.kind == "evict" {
                let asm = unfunded.unwrap();
                assert!(asm.unsigned_inputs.is_empty() && asm.change.is_some(), "the bounty rides out as change");
            } else {
                assert!(unfunded.err().unwrap().to_string().contains("only an evict"));
            }
        }
        let whole = fixture::gap(&t, crate::registry::KEY_MIN, crate::registry::KEY_MAX, 0xa3);
        let split = split_intent(&t, &whole, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap();
        assert!(assemble(&split, &[], SPK, 100_000).err().unwrap().to_string().contains(INSUFFICIENT_FUNDING));
    }

    /// Dust change folds into the fee, so the ceiling binds the outlay rather than the named fee.
    #[test]
    fn folded_dust_counts_against_the_fee_ceiling() {
        let dest = format!("20{}ac", "33".repeat(32));
        let funding = [coin(0xf0, 10 * 100_000_000)];
        let leftover = DUST_SOMPI - 1;
        let paid = 10 * 100_000_000 - MAX_FEE_SOMPI - leftover;
        let why = assemble_payment(&funding, &dest, Amount::Exact(paid), SPK, MAX_FEE_SOMPI).err().unwrap().to_string();
        assert!(why.contains(FEE_CEILING), "the named fee is at the ceiling, and the folded dust takes it over: {why}");
        let at_ceiling = 10 * 100_000_000 - MAX_FEE_SOMPI;
        let asm = assemble_payment(&funding, &dest, Amount::Exact(at_ceiling), SPK, MAX_FEE_SOMPI - leftover).unwrap();
        assert!(asm.change.is_none(), "the leftover folds into the fee, and the outlay is exactly the ceiling");
    }

    #[test]
    fn values_that_overflow_are_refused_by_name() {
        let dest = format!("20{}ac", "33".repeat(32));
        let why = assemble_payment(&[coin(0xf0, 100_000_000)], &dest, Amount::Exact(u64::MAX), SPK, 100_000).err().unwrap();
        assert!(why.to_string().contains("overflow"), "{why}");
        let why = assemble_payment(&[coin(0xf0, u64::MAX), coin(0xf1, 1)], &dest, Amount::All, SPK, 100_000).err().unwrap();
        assert!(why.to_string().contains("overflow"), "{why}");
    }

    /// The ceiling binds a protocol build too, before funding is even considered.
    #[test]
    fn a_protocol_build_is_bound_by_the_fee_ceiling() {
        let t = fixture::templates();
        let (pred, active, succ) = fixture::active(&t, "kaspa");
        let release = release_intent(&t, &pred, &active, &succ, 0).unwrap();
        let why = assemble(&release, &[], SPK, MAX_FEE_SOMPI + 1).err().unwrap().to_string();
        assert!(why.contains(FEE_CEILING), "{why}");

        // A named fee under the ceiling whose folded dust change takes the outlay over it.
        let fee = MAX_FEE_SOMPI - DUST_SOMPI / 2;
        let funding = fee + (DUST_SOMPI - 1) - release.released;
        let why = assemble(&release, &[coin(0xf0, funding)], SPK, fee).err().unwrap().to_string();
        assert!(why.contains(FEE_CEILING), "{why}");
    }

    #[test]
    fn only_a_transfer_mints_a_card() {
        let t = fixture::templates();
        let (pred, active, succ) = fixture::active(&t, "kaspa");
        assert!(
            crate::cards::CardMint::for_deed(&active.state, vec![], OwnerType::Pubkey, [0xff; 32]).is_err(),
            "an off-curve spender"
        );
        let mint = crate::cards::CardMint::for_deed(&active.state, vec![0xa0], OwnerType::Pubkey, owner(5)).unwrap();
        let plan = CardPlan { mint: Some(mint), sweep: vec![] };
        let funded = [coin(0xf0, 10 * 100_000_000)];
        let save = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(5), 0).unwrap();
        assemble_with_cards(&save, &plan, &funded, SPK, 100_000).unwrap();
        let release = release_intent(&t, &pred, &active, &succ, 0).unwrap();
        let why = assemble_with_cards(&release, &plan, &funded, SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("minted in a transfer"), "{why}");
    }

    #[test]
    fn a_transfer_to_another_owner_mints_no_card() {
        let t = fixture::templates();
        let (_, active, _) = fixture::active(&t, "kaspa");
        let funded = [coin(0xf0, 10 * 100_000_000)];
        for (owner_type, to) in [(OwnerType::Pubkey, owner(6)), (OwnerType::P2pkEcdsaEven, owner(5))] {
            let next = crate::state::DeedState { owner_type, owner: to, ..active.state };
            let mint = crate::cards::CardMint::for_deed(&next, vec![0xa0], owner_type, to).unwrap();
            let plan = CardPlan { mint: Some(mint), sweep: vec![] };
            let gift = transfer_intent(&t, &active, owner_type, &to, 0).unwrap();
            let why = assemble_with_cards(&gift, &plan, &funded, SPK, 100_000).err().unwrap().to_string();
            assert!(why.contains("keeps the owner"), "{why}");
            assemble(&gift, &funded, SPK, 100_000).expect("the same transfer without a card");
        }
    }

    #[test]
    fn a_payload_rides_into_the_transaction_and_never_beside_a_mint() {
        let t = fixture::templates();
        let (_, active, _) = fixture::active(&t, "kaspa");
        let funded = [coin(0xf0, 10 * 100_000_000)];
        let transfer = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(6), 0).unwrap();
        let payload = b"terms".to_vec();
        let asm = assemble_with_payload(&transfer, &funded, SPK, 100_000, &payload).unwrap();
        assert_eq!(asm.tx.payload, payload);
        assert!(assemble(&transfer, &funded, SPK, 100_000).unwrap().tx.payload.is_empty());

        let next = crate::state::DeedState { owner: owner(6), ..active.state };
        let mint = crate::cards::CardMint::for_deed(&next, vec![0xa0], OwnerType::Pubkey, owner(6)).unwrap();
        let plan = CardPlan { mint: Some(mint), sweep: vec![] };
        let why = build(&transfer, &plan, &funded, SPK, 100_000, &payload).err().unwrap().to_string();
        assert!(why.contains("a mint writes the payload"), "{why}");
        let card_shaped = [&CARD_MAGIC[..], b"rest"].concat();
        let why = assemble_with_payload(&transfer, &funded, SPK, 100_000, &card_shaped).err().unwrap().to_string();
        assert!(why.contains("under the card magic"), "{why}");
    }

    fn digest(bytes: &[u8]) -> String {
        blake3::hash(bytes).to_hex().to_string()
    }

    /// Every existing intent leaves `change_index` out, so its JSON and its transaction keep their
    /// bytes. The digests are those of the assembler that appends every change.
    #[test]
    fn an_intent_without_a_placed_change_assembles_as_before() {
        let t = fixture::templates();
        let (pred, active, succ) = fixture::active(&t, "kaspa");
        let (ppred, pending, psucc) = fixture::pending(&t, "kaspa");
        let whole = fixture::gap(&t, crate::registry::KEY_MIN, crate::registry::KEY_MAX, 0xa3);
        let funded = [coin(0xf0, 10 * 100_000_000)];
        let transfer = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(6), 0).unwrap();
        let save = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(5), 0).unwrap();
        let evict = evict_intent(&t, &ppred, &pending, &psucc).unwrap();
        let mint = crate::cards::CardMint::for_deed(&active.state, vec![0xa0], OwnerType::Pubkey, owner(5)).unwrap();
        let plan = CardPlan { mint: Some(mint), sweep: vec![] };
        let built: Vec<(TxIntent, AssembledTx)> = vec![
            {
                let i = split_intent(&t, &whole, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap();
                let a = assemble(&i, &funded, SPK, 100_000).unwrap();
                (i, a)
            },
            {
                let i = activate_intent(&t, &pending, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap();
                let a = assemble(&i, &funded, SPK, 100_000).unwrap();
                (i, a)
            },
            (transfer.clone(), assemble(&transfer, &funded, SPK, 100_000).unwrap()),
            (save.clone(), assemble_with_cards(&save, &plan, &funded, SPK, 100_000).unwrap()),
            (transfer.clone(), assemble_with_payload(&transfer, &funded, SPK, 100_000, b"terms").unwrap()),
            {
                let i = release_intent(&t, &pred, &active, &succ, 0).unwrap();
                let a = assemble(&i, &funded, SPK, 100_000).unwrap();
                (i, a)
            },
            (evict.clone(), assemble(&evict, &funded, SPK, 100_000).unwrap()),
            (evict.clone(), assemble_unfunded_evict(&evict, SPK, 100_000).unwrap()),
        ];
        let got: Vec<(String, String)> = built
            .iter()
            .map(|(intent, asm)| {
                let json = serde_json::to_vec(intent).unwrap();
                assert!(!String::from_utf8_lossy(&json).contains("change_index"), "{} carries no change_index", intent.kind);
                (digest(&json), digest(&serde_json::to_vec(&asm.tx).unwrap()))
            })
            .collect();
        let want: [(&str, &str); 8] = GOLDEN;
        for ((intent, _), ((json, tx), (want_json, want_tx))) in built.iter().zip(got.iter().zip(want)) {
            assert_eq!((json.as_str(), tx.as_str()), (want_json, want_tx), "{}", intent.kind);
        }
    }

    const GOLDEN: [(&str, &str); 8] = [
        (
            "4e0cf475b89ee7cbf4e3da357803b516ce1d39ba67b3933b0e09248124b982e6",
            "b362a5997651c502d8d93e7b804635136d73255d6564217a2433e42cc2b3be7e",
        ),
        (
            "e83fa68ad70d4b916f45f2c5dbeb2adf5892024b41f66879b7169d9b66586f81",
            "f1f22fd8e61d38f3779c6ff6b88c376cb7b190e7317a8bdbdf56992a732078e0",
        ),
        (
            "d1c048985c9f17ffc96f966e2085d805bb934b7e0e1cfc23cfda98af203b4acd",
            "8512a9e25a1c59a77290698c34970555767fe2a8319f282619ab2add0792e873",
        ),
        (
            "fb77fa7b29fa34be8118ee34e51f71e33387b7c43ffcc6b46135baaa7ab9f8eb",
            "849267a848e9672b7fd4e16235542060b8bfc53413456d2c2e7206765368311a",
        ),
        (
            "d1c048985c9f17ffc96f966e2085d805bb934b7e0e1cfc23cfda98af203b4acd",
            "701f88ab842a0ed046d5dcc73a8c92910bbd536fd53a7335925d109f937131db",
        ),
        (
            "60f7cbfd0c9b5abb532d8f5590aa1ecad791e1f6521bfab476e60c96892f2d27",
            "ced09cbf7b4fc0adc6b1e64993d0c197c2758c66470b85dd46ab25abc97ad983",
        ),
        (
            "58fb047cf618f6af92a5ff0803d296382058dbb3b77966f561dab868267de750",
            "fe9aa2c1069d33afe377f5b45782c8cff4eba801a1dae2b8039a8c86213655bb",
        ),
        (
            "58fb047cf618f6af92a5ff0803d296382058dbb3b77966f561dab868267de750",
            "74b6f7cd2f825c4676c2aceef120e5b5157596e48752e90d5ade6cec49166f3c",
        ),
    ];

    /// Change under the dust floor folds into the fee when the intent places none.
    #[test]
    fn unplaced_dust_change_still_folds_into_the_fee() {
        let t = fixture::templates();
        let (_, active, _) = fixture::active(&t, "kaspa");
        let transfer = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(6), 0).unwrap();
        let funded = [coin(0xf0, 10 * 100_000_000)];
        let (_, change) = assemble(&transfer, &funded, SPK, 100_000).unwrap().change.unwrap();
        let short = [coin(0xf0, 10 * 100_000_000 - change + DUST_SOMPI - 1)];
        let folded = assemble(&transfer, &short, SPK, 100_000).unwrap();
        assert_eq!(folded.change, None);
        assert_eq!(folded.tx.outputs.len(), transfer.outputs.len());
    }

    /// A bad index fails as itself, before any funding check, so a coin-selecting caller never
    /// reads it as a shortfall.
    #[test]
    fn a_change_index_past_the_outputs_is_refused_before_the_funding() {
        let t = fixture::templates();
        let intent = placed(&t, 9);
        let why = assemble(&intent, &[], SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("past its") && !why.contains(INSUFFICIENT_FUNDING), "{why}");
    }

    #[test]
    fn an_intent_with_a_pending_output_places_no_change() {
        let t = fixture::templates();
        let mut intent = placed(&t, 1);
        intent.pending_output_index = Some(0);
        let why = assemble(&intent, &[coin(0xf0, 10 * 100_000_000)], SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("pending output"), "{why}");
    }

    /// A transfer's input with free outputs, under a kind that no registry check knows.
    fn placed(t: &crate::contracts::Templates, index: u32) -> TxIntent {
        let (_, active, _) = fixture::active(t, "kaspa");
        let mut intent = transfer_intent(t, &active, OwnerType::Pubkey, &owner(6), 0).unwrap();
        intent.kind = "placed".into();
        let dest = |b: u8| format!("20{}ac", format!("{b:02x}").repeat(32));
        intent.outputs.push(crate::intents::IntentOutput { value: 30_000_000, spk: dest(0x33), covenant: None, role: "plain".into() });
        intent.outputs.push(crate::intents::IntentOutput { value: 40_000_000, spk: dest(0x44), covenant: None, role: "plain".into() });
        intent.change_index = Some(index);
        intent
    }

    #[test]
    fn a_placed_change_sits_at_its_index() {
        let t = fixture::templates();
        let fee = 100_000;
        for index in 0..=3u32 {
            let intent = placed(&t, index);
            let funding = 70_000_000 + fee + crate::params::MIN_OUTPUT_VALUE;
            let asm = assemble(&intent, &[coin(0xf0, funding)], SPK, fee).unwrap();
            assert_eq!(asm.change, Some((index, crate::params::MIN_OUTPUT_VALUE)), "the floor itself is enough");
            let mut rest: Vec<u64> = asm.tx.outputs.iter().map(|o| o.value).collect();
            assert_eq!(rest.remove(index as usize), crate::params::MIN_OUTPUT_VALUE);
            assert_eq!(rest, intent.outputs.iter().map(|o| o.value).collect::<Vec<_>>(), "the intent's outputs keep their order");
            assert_eq!(asm.tx.outputs[index as usize].script_public_key.script(), &unhex(SPK).unwrap()[..]);
        }
        let why = assemble(&placed(&t, 4), &[coin(0xf0, 10 * 100_000_000)], SPK, fee).err().unwrap().to_string();
        assert!(why.contains("past its 3 outputs"), "{why}");
    }

    /// A placed change is an output that a covenant requires, so a small one asks for funding
    /// instead of folding into the fee.
    #[test]
    fn a_placed_change_below_the_floor_asks_for_funding() {
        let t = fixture::templates();
        let fee = 100_000;
        for change in [0, 1, DUST_SOMPI - 1, DUST_SOMPI, crate::params::MIN_OUTPUT_VALUE - 1] {
            let funding = 70_000_000 + fee + change;
            let why = assemble(&placed(&t, 1), &[coin(0xf0, funding)], SPK, fee).err().unwrap().to_string();
            assert!(why.starts_with(INSUFFICIENT_FUNDING), "{change}: {why}");
        }
        let why = assemble(&placed(&t, 1), &[coin(0xf0, 70_000_000)], SPK, fee).err().unwrap().to_string();
        assert!(why.starts_with(INSUFFICIENT_FUNDING), "{why}");
    }

    #[test]
    fn a_placed_change_still_needs_a_signed_input() {
        let t = fixture::templates();
        let mut intent = placed(&t, 1);
        intent.inputs[0].value += 70_000_000 + crate::params::MIN_OUTPUT_VALUE + 100_000;
        let why = assemble(&intent, &[], SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("nothing commits to that output"), "{why}");
    }

    #[test]
    fn a_placed_change_is_refused_with_a_mint_on_an_unfunded_evict_and_on_every_registry_kind() {
        let t = fixture::templates();
        let (pred, active, succ) = fixture::active(&t, "kaspa");
        let (ppred, pending, psucc) = fixture::pending(&t, "kaspa");
        let whole = fixture::gap(&t, crate::registry::KEY_MIN, crate::registry::KEY_MAX, 0xa3);
        let funded = [coin(0xf0, 10 * 100_000_000)];

        let mut transfer = transfer_intent(&t, &active, OwnerType::Pubkey, &owner(5), 0).unwrap();
        transfer.change_index = Some(1);
        let mint = crate::cards::CardMint::for_deed(&active.state, vec![0xa0], OwnerType::Pubkey, owner(5)).unwrap();
        let plan = CardPlan { mint: Some(mint), sweep: vec![] };
        let why = assemble_with_cards(&transfer, &plan, &funded, SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("mints no card"), "{why}");

        let mut evict = evict_intent(&t, &ppred, &pending, &psucc).unwrap();
        evict.change_index = Some(2);
        let why = assemble_unfunded_evict(&evict, SPK, 100_000).err().unwrap().to_string();
        assert!(why.contains("never places it"), "{why}");

        let registry = [
            (split_intent(&t, &whole, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap(), Some("kaspa")),
            (activate_intent(&t, &pending, "kaspa", OwnerType::Pubkey, &owner(5)).unwrap(), Some("kaspa")),
            (transfer_intent(&t, &active, OwnerType::Pubkey, &owner(6), 0).unwrap(), None),
            (release_intent(&t, &pred, &active, &succ, 0).unwrap(), None),
            (evict_intent(&t, &ppred, &pending, &psucc).unwrap(), None),
        ];
        for (intent, name) in registry {
            crate::intents::validate_against_params(&intent, &t.params, name).unwrap();
            let moved = TxIntent { change_index: Some(intent.outputs.len() as u32), ..intent };
            let why = crate::intents::validate_against_params(&moved, &t.params, name).err().unwrap().to_string();
            assert!(why.contains("never places it"), "{}: {why}", moved.kind);
        }
    }

    #[test]
    fn a_placed_change_round_trips_through_json() {
        let t = fixture::templates();
        let intent = placed(&t, 1);
        let json = serde_json::to_string(&intent).unwrap();
        assert!(json.contains("\"change_index\":1"), "{json}");
        assert_eq!(serde_json::from_str::<TxIntent>(&json).unwrap(), intent);
        let mut bare: serde_json::Value = serde_json::from_str(&json).unwrap();
        bare.as_object_mut().unwrap().remove("change_index");
        assert_eq!(serde_json::from_value::<TxIntent>(bare).unwrap().change_index, None);
    }
}
