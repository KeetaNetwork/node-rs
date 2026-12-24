//! Integration tests for how `UserClient` publishes writes that span several
//! blocks, driven by an in-memory representative instead of a live node.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use keetanetwork_account::KeyPairType;
use keetanetwork_block::testing::{generate_ed25519_ref, generate_identifier_ref};
use keetanetwork_block::{
	AccountRef, AdjustMethod, Amount, Block, BlockHash, BlockPurpose, BlockTime, Hashable, Operation,
};
use keetanetwork_client::{
	AccountState, Acl, Certificate, ChainPage, ChainQuery, ClientConfig, ClientError, HistoryPage, HistoryQuery,
	KeetaClient, KeetaNetError, LedgerChecksum, LedgerSide, NodeErrorType, NodeTransport, RepPart, Representative,
	TokenBalance, TokioRuntime, TransportFactory, UserClient,
};
use keetanetwork_error::NodeErrorParts;
use keetanetwork_vote::{Fee, Fees, Vote, VoteBuilder, VoteQuote, VoteStaple};

/// A representative that votes for blocks chaining onto the heads it holds and
/// keeps every published staple. Endpoints these tests do not reach fail as if
/// the node were unreachable.
#[derive(Clone, Debug)]
struct MockNode {
	issuer: AccountRef,
	fee: Option<u64>,
	heads: Arc<Mutex<BTreeMap<String, Block>>>,
	staples: Arc<Mutex<Vec<Vec<Block>>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
	mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unscripted<T>() -> Result<T, ClientError> {
	Err(ClientError::Timeout)
}

impl MockNode {
	fn new(fee: Option<u64>) -> Self {
		Self { issuer: generate_ed25519_ref(0x50), fee, heads: Arc::default(), staples: Arc::default() }
	}

	fn client(&self) -> KeetaClient {
		let part = RepPart { key: self.issuer.to_string(), url: String::new(), weight: 1u8.into() };
		let factory = Arc::new(self.clone());
		KeetaClient::with_parts([part], factory, Arc::new(TokioRuntime), ClientConfig::default(), true)
			.with_network(0u8)
	}

	/// The blocks of every published staple, in publish order.
	fn published(&self) -> Vec<Vec<Block>> {
		lock(&self.staples).clone()
	}

	/// Reject `blocks` unless each one chains onto its account's head.
	fn check_chain(&self, blocks: &[Block]) -> Result<(), ClientError> {
		let mut heads: BTreeMap<String, BlockHash> = lock(&self.heads)
			.iter()
			.map(|(account, block)| (account.clone(), block.hash()))
			.collect();
		for block in blocks {
			let account = block.data().account();
			let head = heads
				.insert(account.to_string(), block.hash())
				.unwrap_or_else(|| account.to_opening_hash());
			if head != *block.data().previous() {
				let parts = NodeErrorParts {
					kind: NodeErrorType::Ledger,
					code: "LEDGER_NOT_SUCCESSOR".to_string(),
					message: "block does not chain onto the head".to_string(),
					..Default::default()
				};
				return Err(ClientError::Node { source: Box::new(KeetaNetError::from(parts)) });
			}
		}

		Ok(())
	}
}

impl TransportFactory for MockNode {
	fn create(&self, _: &str) -> Arc<dyn NodeTransport> {
		Arc::new(self.clone())
	}
}

#[async_trait]
impl NodeTransport for MockNode {
	async fn head_block(&self, account: &str) -> Result<Option<Block>, ClientError> {
		Ok(lock(&self.heads).get(account).cloned())
	}

	async fn create_vote(&self, blocks: &[Block], prior: &[Vote], _: Option<&VoteQuote>) -> Result<Vote, ClientError> {
		self.check_chain(blocks)?;

		let now = BlockTime::now().unix_millis();
		let from = BlockTime::from_unix_millis(now - 60_000).unwrap_or_default();
		let to = BlockTime::from_unix_millis(now + 60_000).unwrap_or_default();
		let mut builder = VoteBuilder::new()
			.serial(1u8)
			.issuer(Arc::clone(&self.issuer))
			.validity(from, to)
			.add_blocks(blocks.iter().map(Hashable::hash));
		if !prior.is_empty() {
			builder = builder.permanent();
		} else if let Some(amount) = self.fee {
			let fee = Fee { amount: Amount::from(amount), pay_to: None, token: None };
			builder = builder.fees(Fees::Single { quote: false, fee });
		}

		builder
			.build_signed(self.issuer.as_ref())
			.map_err(|source| ClientError::Vote { source })
	}

	async fn publish_staple(&self, staple: &VoteStaple) -> Result<bool, ClientError> {
		let blocks = staple.blocks().to_vec();
		self.check_chain(&blocks)?;

		let mut heads = lock(&self.heads);
		for block in &blocks {
			heads.insert(block.data().account().to_string(), block.clone());
		}

		lock(&self.staples).push(blocks);
		Ok(true)
	}

	async fn node_version(&self) -> Result<String, ClientError> {
		unscripted()
	}
	async fn balance(&self, _: &str, _: &str) -> Result<Amount, ClientError> {
		unscripted()
	}
	async fn balances(&self, _: &str) -> Result<Vec<TokenBalance>, ClientError> {
		unscripted()
	}
	async fn account_state(&self, _: &str) -> Result<AccountState, ClientError> {
		unscripted()
	}
	async fn account_states(&self, _: &[String]) -> Result<Vec<AccountState>, ClientError> {
		unscripted()
	}
	async fn account_head_info(&self, _: &str) -> Result<Option<(Block, Amount)>, ClientError> {
		unscripted()
	}
	async fn pending_block(&self, _: &str) -> Result<Option<Block>, ClientError> {
		unscripted()
	}
	async fn block(&self, _: BlockHash, _: Option<LedgerSide>) -> Result<Option<Block>, ClientError> {
		unscripted()
	}
	async fn successor_block(&self, _: BlockHash) -> Result<Option<Block>, ClientError> {
		unscripted()
	}
	async fn block_by_idempotent(&self, _: &str, _: &str, _: Option<LedgerSide>) -> Result<Option<Block>, ClientError> {
		unscripted()
	}
	async fn block_votes(&self, _: BlockHash, _: LedgerSide) -> Result<Option<Vec<Vote>>, ClientError> {
		unscripted()
	}
	async fn chain_page(&self, _: &str, _: &ChainQuery) -> Result<ChainPage, ClientError> {
		unscripted()
	}
	async fn history_page(&self, _: &str, _: &HistoryQuery) -> Result<HistoryPage, ClientError> {
		unscripted()
	}
	async fn global_history_page(&self, _: &HistoryQuery) -> Result<HistoryPage, ClientError> {
		unscripted()
	}
	async fn vote_staples_after(&self, _: BlockTime, _: Option<i64>) -> Result<Vec<VoteStaple>, ClientError> {
		unscripted()
	}
	async fn node_representative(&self) -> Result<Representative, ClientError> {
		unscripted()
	}
	async fn representative(&self, _: &str) -> Result<Representative, ClientError> {
		unscripted()
	}
	async fn representatives(&self) -> Result<Vec<Representative>, ClientError> {
		unscripted()
	}
	async fn ledger_checksum(&self) -> Result<LedgerChecksum, ClientError> {
		unscripted()
	}
	async fn acls_by_principal(&self, _: &str) -> Result<Vec<Acl>, ClientError> {
		unscripted()
	}
	async fn acls_by_entity(&self, _: &str) -> Result<Vec<Acl>, ClientError> {
		unscripted()
	}
	async fn certificates(&self, _: &str) -> Result<Vec<Certificate>, ClientError> {
		unscripted()
	}
	async fn certificate(&self, _: &str, _: [u8; 32]) -> Result<Option<Certificate>, ClientError> {
		unscripted()
	}
	async fn create_vote_quote(&self, _: &[Block]) -> Result<VoteQuote, ClientError> {
		unscripted()
	}
	async fn acls_by_principal_with_info(&self, _: &str) -> Result<serde_json::Value, ClientError> {
		unscripted()
	}
	async fn node_stats(&self) -> Result<serde_json::Value, ClientError> {
		unscripted()
	}
	async fn node_peers(&self) -> Result<serde_json::Value, ClientError> {
		unscripted()
	}
}

/// Mint a token to the signer through `node`, returning the client's result.
async fn mint(node: &MockNode) -> Result<bool, ClientError> {
	let token = generate_identifier_ref(0x51, KeyPairType::TOKEN, 0);
	let user = UserClient::from_parts(node.client(), Some(generate_ed25519_ref(0x51)));
	user.modify_token_supply_and_balance(&token, None, Amount::from(100u64), AdjustMethod::Add)
		.await
}

fn assert_supply_then_balance(blocks: &[Block]) {
	assert!(matches!(blocks[0].data().operations(), [Operation::TokenAdminSupply(_)]));
	assert!(matches!(blocks[1].data().operations(), [Operation::TokenAdminModifyBalance(_)]));
}

#[tokio::test]
async fn supply_and_balance_publish_as_one_staple() {
	let node = MockNode::new(None);

	let result = mint(&node).await;
	let staples = node.published();
	assert!(matches!(result, Ok(true)), "the mint must be accepted: {result:?}");
	assert_eq!(staples.len(), 1, "the supply and balance blocks must settle together");
	assert_eq!(staples[0].len(), 2);
	assert_supply_then_balance(&staples[0]);
}

/// The holder also pays the fee here, so the fee block has to chain after the
/// holder's own balance block.
#[tokio::test]
async fn supply_and_balance_settle_when_the_network_charges_a_fee() {
	let node = MockNode::new(Some(1));

	let result = mint(&node).await;
	let staples = node.published();
	assert!(
		matches!(result, Ok(true)),
		"the mint must be accepted, but {} staple(s) settled before: {result:?}",
		staples.len()
	);
	assert_eq!(staples.len(), 1, "the supply and balance blocks must settle together");
	assert_eq!(staples[0].len(), 3);
	assert_supply_then_balance(&staples[0]);
	assert_eq!(staples[0][2].data().purpose(), BlockPurpose::Fee);
}
