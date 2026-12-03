//! A call's view of state: host reads, with the call's own writes on top.
//!
//! Reads are cached for the rest of the call, so a call sees one consistent
//! state and asks the host for each key at most once. A failed call is
//! simply dropped.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use num_bigint::BigUint;

use crate::engine::Effect;
use crate::error::{ledger, EngineError};
use crate::host::{AccountInfo, ContractRecord, Host, HostResult};

/// A state account: its contract and its id.
type StorageKey = (String, Vec<u8>);

/// Host reads made during the call: the state the call started from.
#[derive(Debug, Default)]
struct Reads {
	balances: BTreeMap<(String, String), BigUint>,
	supplies: BTreeMap<String, Option<BigUint>>,
	contracts: BTreeMap<String, Option<ContractRecord>>,
	storage: BTreeMap<StorageKey, Option<Vec<u8>>>,
	/// (from, to, token) → why the ledger would refuse that `SEND`
	send_refusals: BTreeMap<(String, String, String), Option<String>>,
	/// (account, token) → why the ledger would refuse that supply change
	supply_refusals: BTreeMap<(String, String), Option<String>>,
	/// account → why the ledger would refuse it creating a token
	create_token_refusals: BTreeMap<String, Option<String>>,
}

/// A call's state.
#[derive(Debug, Default)]
pub(crate) struct Overlay {
	reads: Reads,
	balances: BTreeMap<(String, String), BigUint>,
	/// Token supplies the call changed, and tokens it created
	supplies: BTreeMap<String, BigUint>,
	/// Account info contracts set during the call
	infos: BTreeMap<String, AccountInfo>,
	/// The call's writes, `None` for deleted
	storage: BTreeMap<StorageKey, Option<Vec<u8>>>,
	/// Contracts' `SEND`s and token administration, in order
	pub(crate) effects: Vec<Effect>,
}

impl Overlay {
	pub(crate) fn balance(&mut self, host: &dyn Host, account: &str, token: &str) -> HostResult<BigUint> {
		let key = (account.to_string(), token.to_string());
		if let Some(balance) = self.balances.get(&key) {
			return Ok(balance.clone());
		}
		Ok(match self.reads.balances.entry(key) {
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.balance(account, token)?).clone(),
		})
	}

	pub(crate) fn credit(
		&mut self,
		host: &dyn Host,
		account: &str,
		token: &str,
		amount: &BigUint,
	) -> Result<(), EngineError> {
		let balance = self.balance(host, account, token)? + amount;
		self.balances
			.insert((account.to_string(), token.to_string()), balance);
		Ok(())
	}

	pub(crate) fn debit(
		&mut self,
		host: &dyn Host,
		account: &str,
		token: &str,
		amount: &BigUint,
	) -> Result<(), EngineError> {
		let held = self.balance(host, account, token)?;
		if held < *amount {
			// Not the balance held: the message is part of the call's outcome,
			// which every representative must give byte for byte, and one
			// that has applied a payment the others have not yet would show
			// another number for the same failure
			return Err(ledger(format!("{account} does not hold {amount} of {token}")));
		}
		self.balances
			.insert((account.to_string(), token.to_string()), held - amount);
		Ok(())
	}

	/// A `SEND` a contract makes: refused, failing the call, unless the
	/// ledger's permissions allow it ([`Host::send_refusal`]).
	pub(crate) fn send(
		&mut self,
		host: &dyn Host,
		from: &str,
		to: &str,
		token: &str,
		amount: &BigUint,
		external: Option<String>,
	) -> Result<(), EngineError> {
		if *amount == BigUint::ZERO {
			return Err(ledger("cannot send a zero amount"));
		}
		self.check_send(host, from, to, token)?;
		self.debit(host, from, token, amount)?;
		self.credit(host, to, token, amount)?;
		self.effects.push(Effect::Send {
			from: from.to_string(),
			to: to.to_string(),
			token: token.to_string(),
			amount: amount.clone(),
			external,
		});
		Ok(())
	}

	/// Fails unless the ledger's permissions allow a `SEND` of `token` from
	/// `from` to `to` ([`Host::send_refusal`]).
	fn check_send(&mut self, host: &dyn Host, from: &str, to: &str, token: &str) -> Result<(), EngineError> {
		let refusal = match self
			.reads
			.send_refusals
			.entry((from.to_string(), to.to_string(), token.to_string()))
		{
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.send_refusal(from, to, token)?).clone(),
		};
		match refusal {
			Some(reason) => Err(ledger(format!("cannot send {token} from {from} to {to}: {reason}"))),
			None => Ok(()),
		}
	}

	pub(crate) fn supply(&mut self, host: &dyn Host, token: &str) -> HostResult<Option<BigUint>> {
		if let Some(supply) = self.supplies.get(token) {
			return Ok(Some(supply.clone()));
		}
		Ok(match self.reads.supplies.entry(token.to_string()) {
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.token_supply(token)?).clone(),
		})
	}

	/// `contract` creates the token `token` (the address it and `nonce`
	/// name), with a supply of zero. Fails if the token exists already, or
	/// unless the ledger's permissions let the contract create tokens
	/// ([`Host::create_token_refusal`]).
	pub(crate) fn create_token(
		&mut self,
		host: &dyn Host,
		contract: &str,
		token: &str,
		nonce: [u8; 32],
		info: AccountInfo,
	) -> Result<(), EngineError> {
		let refusal = match self.reads.create_token_refusals.entry(contract.to_string()) {
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.create_token_refusal(contract)?).clone(),
		};
		if let Some(reason) = refusal {
			return Err(ledger(format!("{contract} cannot create tokens: {reason}")));
		}
		if self.supply(host, token)?.is_some() {
			return Err(ledger(format!("{token} exists already")));
		}
		self.supplies.insert(token.to_string(), BigUint::ZERO);
		self.effects.push(Effect::CreateToken {
			contract: contract.to_string(),
			token: token.to_string(),
			nonce,
			info,
		});
		Ok(())
	}

	/// Fails unless the ledger's permissions let `contract` change `token`'s
	/// supply ([`Host::supply_refusal`]), and returns the supply.
	fn check_supply(&mut self, host: &dyn Host, contract: &str, token: &str) -> Result<BigUint, EngineError> {
		let created = self
			.effects
			.iter()
			.any(|effect| matches!(effect, Effect::CreateToken { token: created, .. } if created == token));
		if created {
			return Err(ledger(format!(
				"{token} is created by this call: its supply can change once its creation is on the ledger"
			)));
		}
		let refusal = match self
			.reads
			.supply_refusals
			.entry((contract.to_string(), token.to_string()))
		{
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.supply_refusal(contract, token)?).clone(),
		};
		if let Some(reason) = refusal {
			return Err(ledger(format!("{contract} cannot change the supply of {token}: {reason}")));
		}
		self.supply(host, token)?
			.ok_or_else(|| ledger(format!("{token} is not a token")))
	}

	/// `contract` mints `amount` of `token` to `to`: the supply grows, and
	/// `to` is credited as by a `SEND` from the token, which the ledger's
	/// permissions must allow.
	pub(crate) fn mint(
		&mut self,
		host: &dyn Host,
		contract: &str,
		token: &str,
		to: &str,
		amount: &BigUint,
	) -> Result<(), EngineError> {
		let supply = self.check_supply(host, contract, token)?;
		self.check_send(host, token, to, token)?;
		self.supplies.insert(token.to_string(), supply + amount);
		self.credit(host, to, token, amount)?;
		self.effects.push(Effect::Mint {
			contract: contract.to_string(),
			token: token.to_string(),
			to: to.to_string(),
			amount: amount.clone(),
		});
		Ok(())
	}

	/// `contract` burns `amount` of `token` from its own balance.
	pub(crate) fn burn(
		&mut self,
		host: &dyn Host,
		contract: &str,
		token: &str,
		amount: &BigUint,
	) -> Result<(), EngineError> {
		let supply = self.check_supply(host, contract, token)?;
		self.debit(host, contract, token, amount)?;
		if supply < *amount {
			return Err(ledger(format!("{token}'s supply is less than {amount}")));
		}
		self.supplies.insert(token.to_string(), supply - amount);
		self.effects.push(Effect::Burn {
			contract: contract.to_string(),
			token: token.to_string(),
			amount: amount.clone(),
		});
		Ok(())
	}

	pub(crate) fn contract(&mut self, host: &dyn Host, address: &str) -> Result<ContractRecord, EngineError> {
		let record = match self.reads.contracts.entry(address.to_string()) {
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.contract(address)?).clone(),
		};
		record.ok_or_else(|| EngineError::UnknownContract { address: address.to_string() })
	}

	pub(crate) fn set_info(&mut self, contract: &str, info: AccountInfo) {
		self.infos.insert(contract.to_string(), info);
	}

	/// The account info contracts set during the call that differs from
	/// what the call started from, by contract.
	pub(crate) fn changed_infos(&self) -> Vec<(String, AccountInfo)> {
		self.infos
			.iter()
			.filter(|(address, info)| {
				let before = self.reads.contracts.get(*address).cloned().flatten();
				before.map(|record| record.info).as_ref() != Some(*info)
			})
			.map(|(address, info)| (address.clone(), info.clone()))
			.collect()
	}

	pub(crate) fn storage_get(&mut self, host: &dyn Host, contract: &str, key: &[u8]) -> HostResult<Option<Vec<u8>>> {
		let entry = (contract.to_string(), key.to_vec());
		if let Some(value) = self.storage.get(&entry) {
			return Ok(value.clone());
		}
		Ok(match self.reads.storage.entry(entry) {
			Entry::Occupied(entry) => entry.get().clone(),
			Entry::Vacant(entry) => entry.insert(host.storage_get(contract, key)?).clone(),
		})
	}

	pub(crate) fn storage_set(&mut self, contract: &str, key: &[u8], value: Option<Vec<u8>>) {
		self.storage
			.insert((contract.to_string(), key.to_vec()), value);
	}

	/// Every account read from the host during the call, with the data it
	/// had: the call's read set.
	pub(crate) fn storage_reads(&self) -> Vec<(String, Vec<u8>, Option<Vec<u8>>)> {
		self.reads
			.storage
			.iter()
			.map(|((contract, key), value)| (contract.clone(), key.clone(), value.clone()))
			.collect()
	}

	/// Every account the call changed from the data it started with, with
	/// its new data, in (contract, key) order. Each was read before it was
	/// written, so the read set says what it had.
	pub(crate) fn storage_writes(&self) -> Vec<(StorageKey, Option<Vec<u8>>)> {
		self.storage
			.iter()
			.filter(|(entry, value)| self.reads.storage.get(*entry) != Some(*value))
			.map(|(entry, value)| (entry.clone(), value.clone()))
			.collect()
	}
}
