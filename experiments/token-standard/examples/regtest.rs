//! Mints, sends and double-spends tokens through a real Neptune node on a
//! private regtest network. See `regtest.sh`, which starts the node.
//!
//! Regtest uses mock proofs: the node checks everything about a transaction
//! except the proofs. So before submitting, each transaction is validated here
//! with Neptune's own `PrimitiveWitness::validate`, which runs the token script.

use std::process::Command;
use std::time::Duration;

use async_trait::async_trait;
use neptune_consensus::block::block_header::BlockPow;
use neptune_consensus::block::Block;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::transaction::announcement::Announcement;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernelProxy;
use neptune_consensus::transaction::transparent_input::TransparentInput;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::transaction::validity::proof_collection::ProofCollection;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::transaction::TransactionProof;
use neptune_consensus::twenty_first::prelude::Mmr;
use neptune_consensus::type_scripts::known_type_scripts::match_type_script_and_generate_witness;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::addition_record::AdditionRecord;
use neptune_mutator_set::commit;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use neptune_rpc_api::api::client::transport::Transport;
use neptune_rpc_api::api::rpc::RpcApi;

use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::json::JsonRequest;
use neptune_rpc_api::model::json::JsonResponse;
use neptune_rpc_api::model::json::JsonResult;
use neptune_wallet::address::SpendingKey;
use neptune_wallet::wallet_entropy::WalletEntropy;
use npt_token_standard::TokenDefinition;
use npt_token_standard::TokenScript;
use npt_token_standard::TokenWitnessMemory;
use num_traits::CheckedSub;
use serde_json::Value;
use tasm_lib::prelude::*;
use tasm_lib::triton_vm::prelude::*;

type Result<T> = std::result::Result<T, String>;

struct Node {
    url: String,
    cli: String,
    cli_port: String,
    http: reqwest::Client,
}

#[async_trait]
impl Transport for Node {
    async fn call(&self, method: &str, params: Value) -> JsonResult<Value> {
        let request = JsonRequest {
            jsonrpc: Some("2.0".to_string()),
            method: method.to_string(),
            params,
            id: Some(1.into()),
        };
        let failed = |e: reqwest::Error| JsonError::ConnectionFailed {
            message: e.to_string(),
        };
        let response = self.http.post(&self.url).json(&request).send().await;
        let value: Value = response.map_err(failed)?.json().await.map_err(failed)?;
        match serde_json::from_value(value).map_err(|_| JsonError::ParseError)? {
            JsonResponse::Success { result, .. } => Ok(result),
            JsonResponse::Error { error, .. } => Err(error),
        }
    }
}

/// A coin somebody can spend.
#[derive(Clone)]
struct Owned {
    utxo: Utxo,
    aocl_leaf_index: u64,
    sender_randomness: Digest,
    receiver_preimage: Digest,
    lock: LockScriptAndWitness,
}

impl Owned {
    fn transparent(&self) -> TransparentInput {
        TransparentInput {
            utxo: self.utxo.clone(),
            aocl_leaf_index: self.aocl_leaf_index,
            sender_randomness: self.sender_randomness,
            receiver_preimage: self.receiver_preimage,
        }
    }

    fn token(&self) -> (Digest, u64) {
        TokenScript::read_utxo(&self.utxo)[0]
    }

    fn npt(&self) -> NativeCurrencyAmount {
        self.utxo.get_native_currency_amount()
    }
}

/// An output of a transaction being built, and how to spend it later.
#[derive(Clone)]
struct Output {
    utxo: Utxo,
    sender_randomness: Digest,
    receiver_preimage: Digest,
    lock: LockScriptAndWitness,
}

impl Output {
    fn to(owner: &str, coins: Vec<Coin>) -> Self {
        let seed = Tip5::hash_varlen(&owner.bytes().map(|b| bfe!(b)).collect::<Vec<_>>());
        let lock = LockScriptAndWitness::standard_hash_lock_from_preimage(seed);
        let salt = Digest::new(SaltedUtxosRandom::digest());
        Self {
            utxo: Utxo::new(lock.program.hash(), coins),
            sender_randomness: salt,
            receiver_preimage: Tip5::hash_pair(seed, seed),
            lock,
        }
    }

    fn token(owner: &str, id: Digest, amount: u64) -> Self {
        Self::to(owner, vec![TokenScript::coin(id, amount)])
    }

    fn npt(owner: &str, amount: NativeCurrencyAmount) -> Self {
        Self::to(owner, vec![Coin::new_native_currency(amount)])
    }

    fn addition_record(&self) -> AdditionRecord {
        commit(
            Tip5::hash(&self.utxo),
            self.sender_randomness,
            self.receiver_preimage.hash(),
        )
    }
}

/// Fresh randomness, borrowed from the salts Neptune draws.
struct SaltedUtxosRandom;

impl SaltedUtxosRandom {
    fn digest() -> [BFieldElement; 5] {
        let (a, b) = (SaltedUtxos::empty().salt, SaltedUtxos::empty().salt);
        [a[0], a[1], a[2], b[0], b[1]]
    }
}

fn fee() -> NativeCurrencyAmount {
    NativeCurrencyAmount::coins(1)
}

fn change(input: &Owned) -> NativeCurrencyAmount {
    input.npt().checked_sub(&fee()).unwrap()
}

struct Built {
    transaction: Transaction,
    outputs: Vec<Output>,
}

impl Node {
    async fn block(&self, height: u64) -> Result<Block> {
        let height = neptune_primitives::block_height::BlockHeight::from(height);
        let selector = neptune_primitives::block_selector::BlockSelector::Height(height);
        let block = self.get_block(selector).await;
        let block = block.map_err(|e| format!("get block: {e}"))?.block;
        Ok(block.ok_or("no such block")?.into())
    }

    async fn tip(&self) -> Result<u64> {
        let height = self.height().await.map_err(|e| format!("height: {e}"))?;
        Ok(u64::from(height.height))
    }

    /// Build a transaction; `outputs` is told the id it would mint.
    async fn build(
        &self,
        inputs: &[Owned],
        mint: Option<TokenDefinition>,
        token_id: Option<Digest>,
        outputs: impl Fn(Digest) -> Vec<Output>,
        check: bool,
    ) -> Result<Built> {
        let index_sets: Vec<_> = inputs
            .iter()
            .map(|i| i.transparent().absolute_index_set())
            .collect();
        let snapshot = self
            .restore_membership_proof(index_sets.clone())
            .await
            .map_err(|e| format!("membership proofs: {e}"))?
            .snapshot;
        let msa: MutatorSetAccumulator = snapshot.synced_mutator_set.into();
        let mut membership_proofs = vec![];
        for (input, data) in inputs.iter().zip(snapshot.membership_proofs) {
            let proof = data
                .extract_ms_membership_proof(
                    input.aocl_leaf_index,
                    input.sender_randomness,
                    input.receiver_preimage,
                )
                .ok_or("unusable membership proof")?;
            if check && !msa.verify(Tip5::hash(&input.utxo), &proof) {
                return Err("coin is not unspent".to_string());
            }
            membership_proofs.push(proof);
        }

        let id = match mint {
            Some(definition) => definition.id(&index_sets[0]),
            None => token_id.unwrap(),
        };
        let outputs = outputs(id);

        let header = self.block(self.tip().await?).await?.header().clone();
        let pow: BlockPow = header.pow.into();
        let transparent: Vec<_> = inputs.iter().map(Owned::transparent).collect();
        let announcements = match pow.lustration_status() {
            Ok(status) => Announcement::lustration_announcements(status, &transparent),
            Err(_) => vec![],
        };
        let kernel = TransactionKernelProxy {
            inputs: inputs
                .iter()
                .zip(&membership_proofs)
                .map(|(i, p)| msa.drop(Tip5::hash(&i.utxo), p))
                .collect(),
            outputs: outputs.iter().map(Output::addition_record).collect(),
            announcements,
            fee: fee(),
            coinbase: None,
            timestamp: Timestamp::now(),
            mutator_set_hash: msa.hash(),
            merge_bit: false,
        }
        .into_kernel();

        let salted_inputs = SaltedUtxos::new(inputs.iter().map(|i| i.utxo.clone()).collect());
        let salted_outputs = SaltedUtxos::new(outputs.iter().map(|o| o.utxo.clone()).collect());
        let utxos = salted_inputs.utxos.iter().chain(&salted_outputs.utxos);
        let type_scripts = Utxo::type_script_hashes(utxos);
        let type_scripts_and_witnesses = type_scripts
            .into_iter()
            .map(|hash| {
                if hash == TokenScript.hash() {
                    let (i, o) = (salted_inputs.clone(), salted_outputs.clone());
                    TokenWitnessMemory::new(&kernel, i, o, id, mint)
                        .type_script_and_witness(&kernel)
                } else {
                    let (i, o) = (salted_inputs.clone(), salted_outputs.clone());
                    match_type_script_and_generate_witness(hash, kernel.clone(), i, o).unwrap()
                }
            })
            .collect();

        let witness = PrimitiveWitness {
            input_utxos: salted_inputs,
            input_membership_proofs: membership_proofs,
            lock_scripts_and_witnesses: inputs.iter().map(|i| i.lock.clone()).collect(),
            type_scripts_and_witnesses,
            output_utxos: salted_outputs,
            output_sender_randomnesses: outputs.iter().map(|o| o.sender_randomness).collect(),
            output_receiver_digests: outputs.iter().map(|o| o.receiver_preimage.hash()).collect(),
            mutator_set_accumulator: msa,
            kernel: kernel.clone(),
        };
        if check {
            // `validate` pairs scripts with witnesses in order of appearance in
            // outputs, then inputs. Proofs use inputs, then outputs.
            let mut to_validate = witness.clone();
            let utxos = witness.output_utxos.utxos.iter();
            let order = Utxo::type_script_hashes(utxos.chain(&witness.input_utxos.utxos));
            to_validate
                .type_scripts_and_witnesses
                .sort_by_key(|script| {
                    let hash = script.program.hash();
                    order.iter().position(|h| *h == hash)
                });
            let result = to_validate.validate().await;
            result.map_err(|e| format!("rejected by local validation: {e}"))?;
        }

        let proof = ProofCollection::produce_mock(&witness, true);
        Ok(Built {
            transaction: Transaction {
                kernel,
                proof: TransactionProof::ProofCollection(proof),
            },
            outputs,
        })
    }

    async fn submit(&self, transaction: &Transaction) -> Result<()> {
        let request = transaction.clone().try_into().map_err(|_| "conversion")?;
        let response = self.submit_transaction(request).await;
        let response = response.map_err(|e| format!("node refused: {e}"))?;
        response
            .success
            .then_some(())
            .ok_or("not successful".to_string())
    }

    fn mine(&self) -> Result<()> {
        let output = Command::new(&self.cli)
            .args(["--port", &self.cli_port, "mine-blocks-to-wallet", "1"])
            .output()
            .map_err(|e| format!("cannot run the CLI: {e}"))?;
        let error = String::from_utf8_lossy(&output.stderr).to_string();
        // Mining can outlast the CLI's time limit of 10 seconds. The node
        // finishes the block anyway, and the caller waits for it.
        let mining = output.status.success() || error.contains("exceeded its deadline");
        mining.then_some(()).ok_or(error)
    }

    /// Submit, mine until the outputs are in a block, and return them as coins.
    async fn confirm(&self, what: &str, built: Built) -> Result<Vec<Owned>> {
        self.submit(&built.transaction).await?;
        // Every 10 seconds the node turns a waiting transaction's proofs into
        // the single proof that a block needs. A new block would outdate them.
        tokio::time::sleep(Duration::from_secs(13)).await;
        let first = self.tip().await? + 1;
        for height in first..first + 3 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            self.mine()?;
            for _ in 0..600 {
                if self.tip().await? >= height {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let block = self.block(height).await?;
            let previous = self.block(height - 1).await?;
            let before = previous.mutator_set_accumulator_after().unwrap();
            let leafs_before = before.aocl.num_leafs();
            let records = block.all_addition_records().unwrap();
            let position = |o: &Output| records.iter().position(|r| *r == o.addition_record());
            let positions: Vec<_> = built.outputs.iter().filter_map(position).collect();
            if positions.len() == built.outputs.len() {
                println!("OK    {what} (block {height})");
                return Ok(built
                    .outputs
                    .into_iter()
                    .zip(positions)
                    .map(|(o, position)| Owned {
                        utxo: o.utxo,
                        aocl_leaf_index: leafs_before + position as u64,
                        sender_randomness: o.sender_randomness,
                        receiver_preimage: o.receiver_preimage,
                        lock: o.lock,
                    })
                    .collect());
            }
        }
        Err(format!("{what}: accepted, but never mined"))
    }
}

/// Regtest's genesis block pays the well-known development wallet.
fn premine() -> Owned {
    let network = Network::RegTest;
    let key: SpendingKey = WalletEntropy::devnet_wallet()
        .nth_generation_spending_key(0)
        .into();
    let lock_script_hash = key.to_address().lock_script_hash();
    let sender_randomness = Block::premine_sender_randomness(network);
    let utxos = Block::premine_utxos();
    let utxo = utxos
        .into_iter()
        .find(|u| u.lock_script_hash() == lock_script_hash)
        .expect("the development wallet has a premine coin");
    let receiver_preimage = key.privacy_preimage();
    let record = commit(
        Tip5::hash(&utxo),
        sender_randomness,
        receiver_preimage.hash(),
    );
    let genesis = Block::genesis(network);
    let outputs = &genesis.body().transaction_kernel.outputs;
    let index = outputs.iter().position(|r| *r == record).unwrap();
    Owned {
        utxo,
        aocl_leaf_index: index as u64,
        sender_randomness,
        receiver_preimage,
        lock: key.lock_script_and_witness(),
    }
}

fn expect_refusal<T>(what: &str, result: Result<T>) -> Result<()> {
    match result {
        Ok(_) => Err(format!("{what}: was accepted!")),
        Err(reason) => {
            // Name the broken rule if the token script refused it.
            let rule = TokenScript::NOT_BALANCED.to_string();
            let reason: String = match reason.contains(&rule) {
                true => "refused by the token script (does not balance)".to_string(),
                false => reason
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect(),
            };
            println!("OK    {what}: {reason}");
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let arg = |i: usize| std::env::args().nth(i).ok_or("usage: URL CLI CLI_PORT");
    let node = Node {
        url: arg(1)?,
        cli: arg(2)?,
        cli_port: arg(3)?,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
    };
    let network = node.network().await.map_err(|e| e.to_string())?.network;
    if network != "regtest" {
        return Err(format!("refusing to run on network '{network}'"));
    }
    println!(
        "Connected to a {network} node at block {}",
        node.tip().await?
    );

    // A token with a supply of 1000, minted to Alice.
    let gold = TokenDefinition {
        metadata: Tip5::hash(&bfe!(1)),
        supply: 1000,
    };
    let premine = premine();
    let rest = change(&premine);
    let mint = |id| vec![Output::npt("alice", rest), Output::token("alice", id, 1000)];
    let built = node
        .build(&[premine.clone()], Some(gold), None, mint, true)
        .await?;
    let spent_twice = built.transaction.clone();
    let coins = node.confirm("mint 1000 tokens to Alice", built).await?;
    let (npt, tokens) = (coins[0].clone(), coins[1].clone());
    let (id, amount) = tokens.token();
    assert_eq!(1000, amount);

    // The same mint again.
    expect_refusal("mint the same token again", node.submit(&spent_twice).await)?;

    // Alice tries to turn 1000 tokens into 1001.
    let rest = change(&npt);
    let inputs = [npt.clone(), tokens.clone()];
    let greedy = |id| vec![Output::npt("alice", rest), Output::token("alice", id, 1001)];
    let result = node.build(&inputs, None, Some(id), greedy, true).await;
    expect_refusal("turn 1000 tokens into 1001", result)?;

    // Alice sends 300 to Bob.
    let send = |id| {
        vec![
            Output::npt("alice", rest),
            Output::token("bob", id, 300),
            Output::token("alice", id, 700),
        ]
    };
    let built = node.build(&inputs, None, Some(id), send, true).await?;
    let double_spend = node.build(&inputs, None, Some(id), send, true).await?;
    let coins = node.confirm("Alice sends 300 tokens to Bob", built).await?;
    let (npt, bobs, alices) = (coins[0].clone(), coins[1].clone(), coins[2].clone());
    assert_eq!((id, 300), bobs.token());
    assert_eq!((id, 700), alices.token());
    let result = node.submit(&double_spend.transaction).await;
    expect_refusal("Alice spends the same tokens again", result)?;

    // Bob sends all of his to Carol. Alice pays the fee.
    let rest = change(&npt);
    let send = |id| vec![Output::npt("alice", rest), Output::token("carol", id, 300)];
    let built = node.build(&[npt, bobs], None, Some(id), send, true).await?;
    let coins = node
        .confirm("Bob sends his 300 tokens to Carol", built)
        .await?;
    let npt = coins[0].clone();
    assert_eq!((id, 300), coins[1].token());

    // An NFT: a supply of one.
    let art = TokenDefinition {
        metadata: Tip5::hash(&bfe!(2)),
        supply: 1,
    };
    let rest = change(&npt);
    let mint = |id| vec![Output::npt("alice", rest), Output::token("alice", id, 1)];
    let built = node.build(&[npt], Some(art), None, mint, true).await?;
    let coins = node.confirm("mint an NFT to Alice", built).await?;
    let (npt, nft) = (coins[0].clone(), coins[1].clone());
    let (nft_id, _) = nft.token();
    assert_ne!(id, nft_id);

    let rest = change(&npt);
    let inputs = [npt, nft];
    let copy = |id| {
        vec![
            Output::npt("alice", rest),
            Output::token("alice", id, 1),
            Output::token("bob", id, 1),
        ]
    };
    let result = node.build(&inputs, None, Some(nft_id), copy, true).await;
    expect_refusal("Alice copies the NFT", result)?;
    let send = |id| vec![Output::npt("alice", rest), Output::token("bob", id, 1)];
    let built = node.build(&inputs, None, Some(nft_id), send, true).await?;
    node.confirm("Alice sends the NFT to Bob", built).await?;

    println!("All steps passed at block {}", node.tip().await?);
    Ok(())
}
