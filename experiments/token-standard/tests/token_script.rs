use neptune_consensus::consensus_rule_set::ConsensusRuleSet;
use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::proof_abstractions::SecretWitness;
use neptune_consensus::transaction::lock_script::LockScript;
use neptune_consensus::transaction::lock_script::LockScriptAndWitness;
use neptune_consensus::transaction::primitive_witness::PrimitiveWitness;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transaction_kernel::TransactionKernelField;
use neptune_consensus::transaction::transaction_kernel::TransactionKernelProxy;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::transaction::validity::collect_lock_scripts::CollectLockScriptsWitness;
use neptune_consensus::transaction::validity::collect_type_scripts::CollectTypeScriptsWitness;
use neptune_consensus::transaction::validity::kernel_to_outputs::KernelToOutputsWitness;
use neptune_consensus::transaction::validity::proof_collection::ProofCollection;
use neptune_consensus::transaction::validity::removal_records_integrity::RemovalRecordsIntegrityWitness;
use neptune_consensus::transaction::Transaction;
use neptune_consensus::transaction::TransactionProof;
use neptune_consensus::type_scripts::known_type_scripts::match_type_script_and_generate_witness;
use neptune_consensus::type_scripts::native_currency::NativeCurrency;
use neptune_consensus::type_scripts::native_currency_amount::NativeCurrencyAmount;
use neptune_mutator_set::commit;
use neptune_mutator_set::ms_membership_proof::MsMembershipProof;
use neptune_mutator_set::mutator_set_accumulator::MutatorSetAccumulator;
use neptune_primitives::mast_hash::MastHash;
use neptune_primitives::network::Network;
use neptune_primitives::timestamp::Timestamp;
use npt_token_standard::type_script_input;
use npt_token_standard::TokenDefinition;
use npt_token_standard::TokenScript;
use npt_token_standard::TokenWitnessMemory;
use tasm_lib::prelude::*;
use tasm_lib::triton_vm::prelude::*;
use tasm_lib::triton_vm::proof::CURRENT_VERSION;

const RULES: ConsensusRuleSet = ConsensusRuleSet::SoftforkEpsilon;

fn digest(n: u64) -> Digest {
    Tip5::hash(&bfe!(n))
}

fn npt(coins: u32) -> Coin {
    Coin::new_native_currency(NativeCurrencyAmount::coins(coins))
}

fn utxo(coins: Vec<Coin>) -> Utxo {
    Utxo::new(LockScript::anyone_can_spend().hash(), coins)
}

/// A transaction spending `inputs` (put in a fresh mutator set) to `outputs`.
struct Tx {
    kernel: TransactionKernel,
    inputs: SaltedUtxos,
    outputs: SaltedUtxos,
    membership_proofs: Vec<MsMembershipProof>,
    msa: MutatorSetAccumulator,
}

impl Tx {
    /// `outputs` is told the id minted by `definition` in this transaction.
    fn new(
        inputs: Vec<Utxo>,
        fee: u32,
        definition: TokenDefinition,
        outputs: impl Fn(Digest) -> Vec<Utxo>,
    ) -> (Self, Digest) {
        let mut msa = MutatorSetAccumulator::default();
        let mut proofs: Vec<MsMembershipProof> = vec![];
        let items: Vec<Digest> = inputs.iter().map(Tip5::hash).collect();
        for (i, item) in items.iter().enumerate() {
            let (randomness, preimage) = (digest(100 + i as u64), digest(200 + i as u64));
            let record = commit(*item, randomness, preimage.hash());
            for (known, proof) in items.iter().zip(proofs.iter_mut()) {
                proof.update_from_addition(*known, &msa, &record).unwrap();
            }
            proofs.push(msa.prove(*item, randomness, preimage));
            msa.add(&record);
        }
        let removals: Vec<_> = items
            .iter()
            .zip(&proofs)
            .map(|(item, proof)| msa.drop(*item, proof))
            .collect();
        let id = removals
            .first()
            .map(|r| definition.id(&r.absolute_indices))
            .unwrap_or_default();
        let outputs = outputs(id);
        let kernel = TransactionKernelProxy {
            inputs: removals,
            outputs: outputs
                .iter()
                .enumerate()
                .map(|(i, u)| {
                    commit(
                        Tip5::hash(u),
                        digest(300 + i as u64),
                        digest(400 + i as u64),
                    )
                })
                .collect(),
            announcements: vec![],
            fee: NativeCurrencyAmount::coins(fee),
            coinbase: None,
            timestamp: Timestamp::now(),
            mutator_set_hash: msa.hash(),
            merge_bit: false,
        }
        .into_kernel();
        let tx = Self {
            kernel,
            inputs: SaltedUtxos::new(inputs),
            outputs: SaltedUtxos::new(outputs),
            membership_proofs: proofs,
            msa,
        };
        (tx, id)
    }

    fn witness(&self, id: Digest, mint: Option<TokenDefinition>) -> TokenWitnessMemory {
        TokenWitnessMemory::new(
            &self.kernel,
            self.inputs.clone(),
            self.outputs.clone(),
            id,
            mint,
        )
    }

    fn run_with(&self, nondeterminism: NonDeterminism) -> Result<(), i128> {
        let input = type_script_input(&self.kernel, &self.inputs, &self.outputs);
        match VM::run(TokenScript.program(), input, nondeterminism) {
            Ok(output) => {
                assert!(output.is_empty());
                Ok(())
            }
            Err(e) => {
                let message = e.to_string();
                // Which rule was broken; 0 for any other crash.
                let id = (7_770_001..=7_770_008).find(|id| message.contains(&id.to_string()));
                eprintln!(
                    "rejected with rule {id:?}: {}",
                    message.lines().next().unwrap_or_default()
                );
                Err(id.unwrap_or(0))
            }
        }
    }

    fn run(&self, id: Digest, mint: Option<TokenDefinition>) -> Result<(), i128> {
        self.run_with(self.witness(id, mint).nondeterminism(&self.kernel))
    }
}

fn gold() -> TokenDefinition {
    TokenDefinition {
        metadata: digest(1),
        supply: 5_000_000_000_000,
    }
}

fn token(id: Digest, amount: u64) -> Utxo {
    utxo(vec![TokenScript::coin(id, amount)])
}

fn raw_token(id: Digest, lo: BFieldElement, hi: BFieldElement) -> Utxo {
    let mut coin = TokenScript::coin(id, 1);
    coin.state[5] = lo;
    coin.state[6] = hi;
    utxo(vec![coin])
}

/// Move tokens without minting.
fn transfer(inputs: Vec<Utxo>, outputs: Vec<Utxo>, id: Digest) -> Result<(), i128> {
    let (tx, _) = Tx::new(inputs, 0, gold(), |_| outputs.clone());
    tx.run(id, None)
}

#[test]
fn full_supply_can_be_minted_once_and_split() {
    let supply = gold().supply;
    let (tx, id) = Tx::new(vec![utxo(vec![npt(10)])], 1, gold(), |id| {
        vec![utxo(vec![npt(9)]), token(id, 7), token(id, supply - 7)]
    });
    assert_eq!(Ok(()), tx.run(id, Some(gold())));
}

#[test]
fn an_nft_is_a_token_with_supply_one() {
    let nft = TokenDefinition {
        metadata: digest(2),
        supply: 1,
    };
    let (tx, id) = Tx::new(vec![utxo(vec![npt(1)])], 1, nft, |id| vec![token(id, 1)]);
    assert_eq!(Ok(()), tx.run(id, Some(nft)));

    let (copied, id) = Tx::new(vec![utxo(vec![npt(1)])], 1, nft, |id| {
        vec![token(id, 1), token(id, 1)]
    });
    assert_eq!(Err(TokenScript::NOT_BALANCED), copied.run(id, Some(nft)));
}

#[test]
fn minting_must_create_exactly_the_declared_supply() {
    for amount in [gold().supply - 1, gold().supply + 1] {
        let (tx, id) = Tx::new(vec![utxo(vec![npt(1)])], 1, gold(), |id| {
            vec![token(id, amount)]
        });
        assert_eq!(Err(TokenScript::NOT_BALANCED), tx.run(id, Some(gold())));
    }
}

#[test]
fn the_id_binds_supply_metadata_and_first_input() {
    let input = || vec![utxo(vec![npt(1)])];
    let more = TokenDefinition {
        supply: gold().supply * 2,
        ..gold()
    };
    let renamed = TokenDefinition {
        metadata: digest(9),
        ..gold()
    };
    for lie in [more, renamed] {
        let (tx, id) = Tx::new(input(), 1, gold(), |id| vec![token(id, lie.supply)]);
        assert_eq!(Err(TokenScript::WRONG_MINT_ID), tx.run(id, Some(lie)));
    }

    // Minting more of an existing token in another transaction.
    let (_, existing) = Tx::new(input(), 1, gold(), |_| vec![]);
    let (tx, new) = Tx::new(vec![utxo(vec![npt(2)])], 2, gold(), |_| {
        vec![token(existing, gold().supply)]
    });
    assert_ne!(existing, new);
    assert_eq!(
        Err(TokenScript::WRONG_MINT_ID),
        tx.run(existing, Some(gold()))
    );
}

#[test]
fn only_the_first_input_of_this_transaction_counts() {
    // The prover shows the program another transaction's inputs.
    let (other, id) = Tx::new(vec![utxo(vec![npt(1)])], 1, gold(), |_| vec![]);
    let (tx, _) = Tx::new(vec![utxo(vec![npt(2)])], 2, gold(), |_| {
        vec![token(id, gold().supply)]
    });
    let mut witness = tx.witness(id, Some(gold()));
    witness.kernel_inputs = other.kernel.inputs.clone();
    assert_eq!(Err(0), tx.run_with(witness.nondeterminism(&tx.kernel)));
    assert_eq!(Err(0), tx.run_with(witness.nondeterminism(&other.kernel)));
}

#[test]
fn minting_needs_an_input() {
    let (tx, id) = Tx::new(vec![], 0, gold(), |id| vec![token(id, gold().supply)]);
    assert_eq!(
        Err(TokenScript::MINT_WITHOUT_INPUT),
        tx.run(id, Some(gold()))
    );
}

#[test]
fn transfers_must_balance() {
    let id = digest(5);
    let two = || vec![token(id, 60), token(id, 40)];
    let send = |a, b| transfer(two(), vec![token(id, a), token(id, b)], id);
    assert_eq!(Ok(()), send(1, 99));
    assert_eq!(Ok(()), send(50, 50));
    assert_eq!(Err(TokenScript::NOT_BALANCED), send(1, 100));
    assert_eq!(Err(TokenScript::NOT_BALANCED), send(1, 98));

    // From nothing, and to nothing.
    let npt_only = || vec![utxo(vec![npt(1)])];
    let created = transfer(npt_only(), vec![token(id, 1)], id);
    assert_eq!(Err(TokenScript::NOT_BALANCED), created);
    assert_eq!(
        Err(TokenScript::NOT_BALANCED),
        transfer(two(), npt_only(), id)
    );
}

#[test]
fn large_amounts_carry_between_limbs() {
    let id = digest(5);
    let max = u64::MAX;
    let whole = || vec![token(id, max)];
    let split = || vec![token(id, 0xffff_ffff), token(id, max - 0xffff_ffff)];
    assert_eq!(Ok(()), transfer(whole(), split(), id));
    assert_eq!(Ok(()), transfer(split(), whole(), id));
}

#[test]
fn overflow_is_rejected() {
    // 2^64 + 1 must not wrap around to 1.
    let id = digest(5);
    let outputs = vec![token(id, u64::MAX), token(id, 2)];
    assert_eq!(Err(0), transfer(vec![token(id, 1)], outputs, id));
}

#[test]
fn malformed_amounts_are_rejected() {
    let id = digest(5);
    let minus_one = -bfe!(1);
    let too_big = bfe!(1_u64 << 32);
    for (lo, hi) in [
        (minus_one, bfe!(0)),
        (bfe!(1), minus_one),
        (too_big, bfe!(0)),
    ] {
        let outputs = vec![token(id, 2), raw_token(id, lo, hi)];
        let result = transfer(vec![token(id, 1)], outputs, id);
        assert_eq!(Err(TokenScript::AMOUNT_NOT_U64), result);
    }
    let zero = vec![token(id, 1), raw_token(id, bfe!(0), bfe!(0))];
    let result = transfer(vec![token(id, 1)], zero, id);
    assert_eq!(Err(TokenScript::ZERO_AMOUNT), result);

    for len in [0, 6, 8] {
        let mut coin = TokenScript::coin(id, 1);
        coin.state.resize(len, bfe!(0));
        let result = transfer(vec![token(id, 1)], vec![utxo(vec![coin])], id);
        assert_eq!(Err(TokenScript::BAD_STATE_LENGTH), result);
    }
}

#[test]
fn one_token_cannot_become_another() {
    let (a, b) = (digest(5), digest(6));
    for id in [a, b] {
        let result = transfer(vec![token(a, 1)], vec![token(b, 1)], id);
        assert_eq!(Err(TokenScript::MIXED_TOKENS), result);
    }
    // Two tokens in one transaction are not supported, even when balanced.
    let both = || vec![token(a, 1), token(b, 1)];
    assert_eq!(Err(TokenScript::MIXED_TOKENS), transfer(both(), both(), a));
}

#[test]
fn tokens_hidden_among_other_coins_are_counted() {
    let id = digest(5);
    let hidden = utxo(vec![
        npt(1),
        TokenScript::coin(id, 1),
        TokenScript::coin(id, 1),
    ]);
    let inputs = || vec![utxo(vec![npt(1), TokenScript::coin(id, 1)])];
    let result = transfer(inputs(), vec![hidden.clone()], id);
    assert_eq!(Err(TokenScript::NOT_BALANCED), result);
    assert_eq!(Ok(()), transfer(vec![token(id, 2)], vec![hidden], id));
}

#[test]
fn lying_about_the_utxos_is_rejected() {
    let id = digest(5);
    let (tx, _) = Tx::new(vec![token(id, 1)], 0, gold(), |_| vec![token(id, 2)]);
    let mut lie = tx.witness(id, None);
    lie.salted_input_utxos.utxos = vec![token(id, 2)];
    let result = tx.run_with(lie.nondeterminism(&tx.kernel));
    assert_eq!(Err(TokenScript::BAD_SALTED_UTXOS), result);
    let mut lie = tx.witness(id, None);
    lie.salted_output_utxos.utxos = vec![token(id, 1)];
    let result = tx.run_with(lie.nondeterminism(&tx.kernel));
    assert_eq!(Err(TokenScript::BAD_SALTED_UTXOS), result);
}

#[test]
fn coins_can_be_read_back() {
    let (id, amount) = (digest(5), u64::MAX - 3);
    let mixed = utxo(vec![npt(1), TokenScript::coin(id, amount)]);
    assert_eq!(vec![(id, amount)], TokenScript::read_utxo(&mixed));
    assert_eq!(None, TokenScript::read_coin(&npt(1)));
}

/// Prove everything for real, then ask Neptune's own verifier.
async fn prove_and_verify(tx: &Tx, id: Digest, mint: Option<TokenDefinition>) {
    let native = match_type_script_and_generate_witness(
        NativeCurrency.hash(),
        tx.kernel.clone(),
        tx.inputs.clone(),
        tx.outputs.clone(),
    )
    .unwrap();
    let token = tx.witness(id, mint).type_script_and_witness(&tx.kernel);

    // Proofs are matched with the hashes in order of first appearance.
    let mut order: Vec<Digest> = vec![NativeCurrency.hash()];
    for coin in tx
        .inputs
        .utxos
        .iter()
        .chain(&tx.outputs.utxos)
        .flat_map(Utxo::coins)
    {
        if !order.contains(&coin.type_script_hash) {
            order.push(coin.type_script_hash);
        }
    }
    let type_scripts: Vec<_> = order
        .iter()
        .map(|hash| match *hash == TokenScript.hash() {
            true => token.clone(),
            false => native.clone(),
        })
        .collect();

    let outputs = tx.outputs.utxos.len() as u64;
    let lock = LockScriptAndWitness::new(LockScript::anyone_can_spend().program);
    let pw = PrimitiveWitness {
        input_utxos: tx.inputs.clone(),
        input_membership_proofs: tx.membership_proofs.clone(),
        lock_scripts_and_witnesses: vec![lock; tx.inputs.utxos.len()],
        type_scripts_and_witnesses: type_scripts,
        output_utxos: tx.outputs.clone(),
        output_sender_randomnesses: (0..outputs).map(|i| digest(300 + i)).collect(),
        output_receiver_digests: (0..outputs).map(|i| digest(400 + i)).collect(),
        mutator_set_accumulator: tx.msa.clone(),
        kernel: tx.kernel.clone(),
    };

    let prove = |name: &str, program: Program, claim: Claim, nd: NonDeterminism| {
        let claim = claim.about_version(CURRENT_VERSION);
        let input = PublicInput::new(claim.input.clone());
        let (aet, output) = VM::trace_execution(program, input, nd).unwrap();
        assert_eq!(claim.output, output, "{name}");
        println!("{name}: 2^{} rows", aet.padded_height().ilog2());
        Stark::default().prove(&claim, &aet).unwrap().into()
    };
    macro_rules! prove_witness {
        ($w:ty) => {{
            let w = <$w>::from(&pw);
            prove(stringify!($w), w.program(), w.claim(), w.nondeterminism())
        }};
    }
    let kernel_hash = tx.kernel.mast_hash();
    let kernel_input = kernel_hash.reversed().values().to_vec();
    let script_input = type_script_input(&tx.kernel, &tx.inputs, &tx.outputs).individual_tokens;
    let collection = ProofCollection {
        removal_records_integrity: prove_witness!(RemovalRecordsIntegrityWitness),
        collect_lock_scripts: prove_witness!(CollectLockScriptsWitness),
        kernel_to_outputs: prove_witness!(KernelToOutputsWitness),
        collect_type_scripts: prove_witness!(CollectTypeScriptsWitness),
        lock_scripts_halt: pw
            .lock_scripts_and_witnesses
            .iter()
            .map(|l| {
                let claim = Claim::new(l.program.hash()).with_input(kernel_input.clone());
                prove("lock script", l.program.clone(), claim, l.nondeterminism())
            })
            .collect(),
        type_scripts_halt: pw
            .type_scripts_and_witnesses
            .iter()
            .map(|t| {
                let hash = t.program.hash();
                let name = match hash == TokenScript.hash() {
                    true => "TOKEN SCRIPT",
                    false => "native currency",
                };
                let claim = Claim::new(hash).with_input(script_input.clone());
                prove(name, t.program.clone(), claim, t.nondeterminism())
            })
            .collect(),
        lock_script_hashes: pw
            .lock_scripts_and_witnesses
            .iter()
            .map(|l| l.program.hash())
            .collect(),
        type_script_hashes: order,
        kernel_mast_hash: kernel_hash,
        salted_inputs_hash: Tip5::hash(&tx.inputs),
        salted_outputs_hash: Tip5::hash(&tx.outputs),
        merge_bit_mast_path: tx.kernel.mast_path(TransactionKernelField::MergeBit),
    };

    let mut swapped_proofs = collection.clone();
    let valid = |c: ProofCollection| {
        let transaction = Transaction {
            kernel: tx.kernel.clone(),
            proof: TransactionProof::ProofCollection(c),
        };
        async move { transaction.is_valid(Network::Main, RULES).await }
    };
    assert!(valid(collection).await, "Neptune's verifier must accept it");

    // Each type script needs its own proof; another one does not pass.
    swapped_proofs.type_scripts_halt.swap(0, 1);
    assert!(!valid(swapped_proofs).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn neptunes_verifier_accepts_a_mint() {
    let supply = gold().supply;
    let (tx, id) = Tx::new(vec![utxo(vec![npt(10)])], 1, gold(), |id| {
        vec![utxo(vec![npt(9)]), token(id, supply)]
    });
    prove_and_verify(&tx, id, Some(gold())).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn neptunes_verifier_accepts_a_transfer() {
    let id = digest(5);
    let inputs = vec![utxo(vec![npt(10)]), token(id, 100)];
    let (tx, _) = Tx::new(inputs, 1, gold(), |_| {
        vec![utxo(vec![npt(9)]), token(id, 30), token(id, 70)]
    });
    prove_and_verify(&tx, id, None).await;
}

/// The hash is the standard's identity: if the program changes in any way,
/// including through a `tasm-lib` upgrade, existing tokens stay under the old
/// hash and need the old program to be spent.
#[test]
fn script_hash_is_pinned() {
    assert_eq!(
        "2f4ec4a42b2d09ee17be73250833344458f2c89c9a60256b383381ce876ec7147e1bcc3a06560fa9",
        TokenScript.hash().to_hex()
    );
}
