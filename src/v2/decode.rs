//! Decodes the transactions of a migrated registry from their signature scripts.

use crate::contracts::Template;
use crate::names;
use crate::state::{DeedState, OwnerType};
use crate::watch::parse_pushes;

use super::contracts::{Entrypoint, Templates};
use super::merkle::Leaf;
use super::state::{CommitState, GapState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<S> {
    pub state: S,
    pub entry: Entrypoint,
    pub args: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryOp {
    SetRoot { gap: GapState, root: [u8; 32], count: u64 },
    Migrate { gap: GapState, leaf: Leaf },
    Register { gap: GapState, name: String, owner_type: OwnerType, owner: [u8; 32], card_hash: [u8; 32], commit: CommitState },
    Transfer { spent: DeedState, new_owner_type: OwnerType, new_owner: [u8; 32] },
    Release { pred: GapState, dying: DeedState, succ: GapState },
}

/// The state region of `redeem`, if it has the length and hash of `template`.
fn state_region<'a>(template: &Template, redeem: &'a [u8]) -> Option<&'a [u8]> {
    if redeem.len() != template.bytecode.len() {
        return None;
    }
    let end = template.state_start.checked_add(template.state_len)?;
    let state = redeem.get(template.state_start..end)?;
    (silverscript_abi::template_hash(&redeem[..template.state_start], &redeem[end..]) == template.template_hash()).then_some(state)
}

fn decode_input<S>(
    template: &Template,
    entries: &[Entrypoint],
    sig_script: &[u8],
    what: &str,
    decode: fn(&[u8]) -> Result<S, String>,
) -> Result<Decoded<S>, String> {
    let pushes = parse_pushes(sig_script)?;
    if pushes.len() < 2 {
        return Err("sigscript has no dispatch tag + redeem".into());
    }
    let (tag, redeem) = (&pushes[pushes.len() - 2], &pushes[pushes.len() - 1]);
    let region = state_region(template, redeem).ok_or_else(|| format!("redeem does not match the {what} template"))?;
    let entry = Entrypoint::from_tag(tag, entries).ok_or_else(|| format!("unknown dispatch tag for the {what} template"))?;
    let args = &pushes[..pushes.len() - 2];
    if args.len() != entry.arity() {
        return Err(format!("{} takes {} arguments, this sigscript pushes {}", entry.name(), entry.arity(), args.len()));
    }
    Ok(Decoded { state: decode(region)?, entry, args: args.to_vec() })
}

/// Whether the last push of a sigscript is a redeem of this template.
fn spends_template(template: &Template, sig_script: &[u8]) -> bool {
    parse_pushes(sig_script).ok().is_some_and(|p| p.last().is_some_and(|redeem| state_region(template, redeem).is_some()))
}

fn arg32(args: &[Vec<u8>], i: usize) -> Result<[u8; 32], String> {
    args.get(i).and_then(|a| <[u8; 32]>::try_from(a.as_slice()).ok()).ok_or_else(|| format!("argument {i} is not 32 bytes"))
}

fn arg_byte(args: &[Vec<u8>], i: usize) -> Result<u8, String> {
    match args.get(i).map(Vec::as_slice) {
        Some([]) => Ok(0),
        Some([b]) => Ok(*b),
        _ => Err(format!("argument {i} is not one byte")),
    }
}

/// A script number of at most 8 bytes, which is what the covenant accepted.
fn arg_int(args: &[Vec<u8>], i: usize) -> Result<i64, String> {
    let bytes = args.get(i).ok_or_else(|| format!("no argument {i}"))?;
    if bytes.len() > 8 {
        return Err(format!("argument {i} is longer than a script number"));
    }
    let Some((&last, _)) = bytes.split_last() else { return Ok(0) };
    let mut magnitude = 0i64;
    for (k, b) in bytes.iter().enumerate() {
        let b = if k == bytes.len() - 1 { b & 0x7f } else { *b };
        magnitude |= (b as i64) << (8 * k);
    }
    Ok(if last & 0x80 != 0 { -magnitude } else { magnitude })
}

impl Templates {
    pub fn decode_gap_input(&self, sig_script: &[u8]) -> Result<Decoded<GapState>, String> {
        decode_input(&self.gap, &Entrypoint::GAP, sig_script, "gap", GapState::decode)
    }

    pub fn decode_deed_input(&self, sig_script: &[u8]) -> Result<Decoded<DeedState>, String> {
        decode_input(&self.deed, &Entrypoint::DEED, sig_script, "deed", DeedState::decode)
    }

    pub fn decode_commit_input(&self, sig_script: &[u8]) -> Result<Decoded<CommitState>, String> {
        decode_input(&self.commit, &Entrypoint::COMMIT, sig_script, "commit", CommitState::decode)
    }

    /// `Ok(None)` is not a registry transaction. `Err` is a registry spend that does not decode,
    /// which a transaction that consensus accepted cannot be.
    pub fn classify(&self, input_sig_scripts: &[Vec<u8>]) -> Result<Option<RegistryOp>, String> {
        let Some(first) = input_sig_scripts.first() else { return Ok(None) };
        if spends_template(&self.gap, first) {
            let gap = self.decode_gap_input(first)?;
            return self.classify_gap(&gap, input_sig_scripts).map(Some);
        }
        if !spends_template(&self.deed, first) {
            return Ok(None);
        }
        let deed = self.decode_deed_input(first)?;
        match deed.entry {
            Entrypoint::Transfer => {
                let ot = arg_byte(&deed.args, 0)?;
                let new_owner_type = OwnerType::from_byte(ot).ok_or(format!("unknown owner type {ot:#04x}"))?;
                Ok(Some(RegistryOp::Transfer { spent: deed.state, new_owner_type, new_owner: arg32(&deed.args, 1)? }))
            }
            other => Err(format!("a deed at input 0 cannot run {}", other.name())),
        }
    }

    fn classify_gap(&self, gap: &Decoded<GapState>, scripts: &[Vec<u8>]) -> Result<RegistryOp, String> {
        match gap.entry {
            Entrypoint::SetRoot => {
                let count = u64::try_from(arg_int(&gap.args, 1)?).map_err(|_| "setRoot with a negative count")?;
                Ok(RegistryOp::SetRoot { gap: gap.state, root: arg32(&gap.args, 0)?, count })
            }
            Entrypoint::Migrate => Ok(RegistryOp::Migrate { gap: gap.state, leaf: Leaf::decode(&gap.args[0])? }),
            Entrypoint::Register => {
                let name = String::from_utf8(gap.args[0].clone()).map_err(|e| e.to_string())?;
                names::validate(&name)?;
                let ot = arg_byte(&gap.args, 1)?;
                let owner_type = OwnerType::from_byte(ot).ok_or(format!("unknown owner type {ot:#04x}"))?;
                let commit_idx = usize::try_from(arg_int(&gap.args, 6)?).map_err(|_| "register with a negative commit index")?;
                let commit = scripts
                    .get(commit_idx)
                    .ok_or("register names a commit input that is not there")
                    .and_then(|s| self.decode_commit_input(s).map_err(|_| "the commit input of a register is no commit"))?;
                Ok(RegistryOp::Register {
                    gap: gap.state,
                    name,
                    owner_type,
                    owner: arg32(&gap.args, 2)?,
                    card_hash: arg32(&gap.args, 5)?,
                    commit: commit.state,
                })
            }
            Entrypoint::Merge => {
                let deed = scripts
                    .get(1)
                    .ok_or("merge without an input 1")
                    .and_then(|s| self.decode_deed_input(s).map_err(|_| "input 1 of a merge is no deed"))?;
                let succ = scripts
                    .get(2)
                    .ok_or("merge without an input 2")
                    .and_then(|s| self.decode_gap_input(s).map_err(|_| "input 2 of a merge is no gap"))?;
                if succ.entry != Entrypoint::Absorbed || deed.entry != Entrypoint::Release {
                    return Err("a merge pairs release at seat 1 and absorbed at seat 2".into());
                }
                Ok(RegistryOp::Release { pred: gap.state, dying: deed.state, succ: succ.state })
            }
            other => Err(format!("a gap at input 0 cannot run {}", other.name())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_number_decodes_as_the_engine_reads_it() {
        let a = |b: &[u8]| arg_int(&[b.to_vec()], 0).unwrap();
        assert_eq!(a(&[]), 0);
        assert_eq!(a(&[0x05]), 5);
        assert_eq!(a(&[0x85]), -5);
        assert_eq!(a(&[0xc5, 0x14]), 5317);
        assert!(arg_int(&[vec![1; 9]], 0).is_err());
    }
}
