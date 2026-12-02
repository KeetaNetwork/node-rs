//! A tip jar, the smallest useful contract: a demo to start from.
//!
//! Whoever sends `Open` owns the jar. Anyone can then `Tip`, attaching
//! tokens and leaving a short message. Only the owner can `Withdraw`, which
//! sends everything in the jar to them. `Show` returns the jar.
//!
//! Account: `state_id(["jar"])` holds the [`Jar`] (borsh). Every
//! instruction lists it, writable except for `Show`.
//!
//! Exercises: one-time setup, the caller, attached funds, `send`, return
//! data, and refusing a call with `ensure!`.

use borsh::{BorshDeserialize, BorshSerialize};
use keetanetwork_contract_std::{
	attribute, bail, ensure, entrypoint, send, set_return_data, state_id, Address, Context, ContractResult, StateId,
};

/// The longest message a tip can carry, in bytes.
pub const MAX_MESSAGE: usize = 140;

/// What the contract keeps in its one account.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq)]
#[cfg_attr(not(target_os = "solana"), derive(borsh::BorshSchema))]
pub struct Jar {
	pub owner: Address,
	/// Tips ever received
	pub tips: u64,
	/// What the jar holds now, by token
	pub holdings: Vec<(Address, u128)>,
	/// The latest tip's message, and who left it
	pub last_message: String,
	pub last_tipper: Option<Address>,
}

/// The instruction data: borsh, one byte for the variant, then its fields.
#[derive(BorshSerialize, BorshDeserialize, Debug)]
#[cfg_attr(not(target_os = "solana"), derive(borsh::BorshSchema))]
pub enum Instruction {
	/// The caller becomes the owner. Only once.
	Open,
	/// Attach the tip as funds.
	Tip { message: String },
	/// Owner only: send everything in the jar to the owner.
	Withdraw,
	/// Returns the borsh [`Jar`].
	Show,
}

/// The jar account's id. Clients compute the same id off-chain.
pub fn jar_id() -> StateId {
	state_id(&[b"jar"])
}

entrypoint!(process);

fn process(ctx: &mut Context) -> ContractResult {
	let instruction = Instruction::try_from_slice(ctx.data)?;
	let caller = ctx.caller;
	let funds: Vec<(Address, u128)> = ctx
		.funds
		.iter()
		.map(|fund| (fund.token, fund.amount))
		.collect();
	let account = ctx.own_account(0, &jar_id())?;

	if let Instruction::Open = instruction {
		ensure!(account.is_empty(), "the jar is already open");
		ensure!(funds.is_empty(), "opening takes no funds");
		let jar = Jar { owner: caller, tips: 0, holdings: Vec::new(), last_message: String::new(), last_tipper: None };
		account.store(&jar)?;
		attribute("action", "open");
		return Ok(());
	}

	let Some(mut jar) = account.load::<Jar>()? else {
		bail!("the jar is not open yet");
	};

	match instruction {
		Instruction::Open => unreachable!("handled above"),
		Instruction::Show => {
			set_return_data(&borsh::to_vec(&jar)?);
			return Ok(());
		}
		Instruction::Tip { message } => {
			ensure!(!funds.is_empty(), "attach some tokens to tip");
			ensure!(message.len() <= MAX_MESSAGE, "messages are at most ", MAX_MESSAGE, " bytes");
			for (token, amount) in funds {
				match jar.holdings.iter_mut().find(|(held, _)| *held == token) {
					Some((_, held)) => *held += amount,
					None => jar.holdings.push((token, amount)),
				}
			}
			jar.tips += 1;
			jar.last_message = message;
			jar.last_tipper = Some(caller);
			attribute("action", "tip");
			attribute("tips", jar.tips);
		}
		Instruction::Withdraw => {
			ensure!(caller == jar.owner, "only the owner can withdraw");
			ensure!(!jar.holdings.is_empty(), "the jar is empty");
			for (token, amount) in jar.holdings.drain(..) {
				send(&jar.owner, &token, amount, Some("TIP JAR"));
			}
			attribute("action", "withdraw");
		}
	}
	account.store(&jar)
}

/// What the contract's instruction data, state account and view look like,
/// for explorers and other tools (off-chain only; see
/// `keetanetwork_contract_std::interface`).
#[cfg(not(target_os = "solana"))]
pub fn contract_interface() -> keetanetwork_contract_std::interface::Interface {
	use keetanetwork_contract_std::interface::{Interface, Seed};
	Interface::new("keeta-tip-jar")
		.instruction::<Instruction>()
		.account::<Jar>("jar", &[Seed::bytes(b"jar")])
		.view::<Jar>("Show")
}
