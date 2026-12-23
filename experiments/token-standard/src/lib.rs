//! EXPERIMENTAL, UNAUDITED token and NFT type script for Neptune Cash.
//!
//! See `README.md` for the rules and the known limits.

#![recursion_limit = "4096"]

use std::collections::HashMap;
use std::sync::OnceLock;

use neptune_consensus::proof_abstractions::tasm::program::TritonProgram;
use neptune_consensus::transaction::primitive_witness::SaltedUtxos;
use neptune_consensus::transaction::transaction_kernel::TransactionKernel;
use neptune_consensus::transaction::transaction_kernel::TransactionKernelField;
use neptune_consensus::transaction::utxo::Coin;
use neptune_consensus::transaction::utxo::Utxo;
use neptune_consensus::type_scripts::TypeScriptAndWitness;
use neptune_mutator_set::removal_record::absolute_index_set::AbsoluteIndexSet;
use neptune_mutator_set::removal_record::RemovalRecord;
use neptune_primitives::mast_hash::MastHash;
// The `TasmObject` derive macro looks for `crate::tasm_lib`.
pub use tasm_lib;
use tasm_lib::arithmetic::u64::add::Add as U64Add;
use tasm_lib::data_type::DataType;
use tasm_lib::field;
use tasm_lib::field_with_size;
use tasm_lib::hashing::algebraic_hasher::hash_varlen::HashVarlen;
use tasm_lib::hashing::merkle_verify::MerkleVerify;
use tasm_lib::memory::encode_to_memory;
use tasm_lib::memory::FIRST_NON_DETERMINISTICALLY_INITIALIZED_MEMORY_ADDRESS;
use tasm_lib::prelude::*;
use tasm_lib::structure::verify_nd_si_integrity::VerifyNdSiIntegrity;
use tasm_lib::triton_vm;
use tasm_lib::triton_vm::prelude::*;
use tasm_lib::twenty_first::math::bfield_codec::BFieldCodec;

/// Number of field elements in a token coin's state: 5 for the token id and 2
/// for the amount (low limb first).
pub const STATE_LEN: usize = 7;

/// What a token is: fixed when it is minted and committed to by its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenDefinition {
    /// Hash of the metadata (name, symbol, decimals, image hash, ...).
    pub metadata: Digest,

    /// The total supply, all of it created by the minting transaction.
    /// An NFT is a token with a supply of 1.
    pub supply: u64,
}

impl TokenDefinition {
    /// The id of the token minted by a transaction whose first input has the
    /// given index set. That input can be spent only once, so the id can be
    /// minted only once.
    pub fn id(&self, first_input: &AbsoluteIndexSet) -> Digest {
        let supply = Digest::new([
            bfe!(self.supply & 0xffff_ffff),
            bfe!(self.supply >> 32),
            bfe!(0),
            bfe!(0),
            bfe!(0),
        ]);
        let seed = Tip5::hash_pair(Tip5::hash(first_input), self.metadata);
        Tip5::hash_pair(seed, supply)
    }
}

/// The type script that governs all tokens and NFTs of this standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenScript;

impl TokenScript {
    pub const BAD_SALTED_UTXOS: i128 = 7_770_001;
    pub const BAD_STATE_LENGTH: i128 = 7_770_002;
    pub const MIXED_TOKENS: i128 = 7_770_003;
    pub const AMOUNT_NOT_U64: i128 = 7_770_004;
    pub const ZERO_AMOUNT: i128 = 7_770_005;
    pub const MINT_WITHOUT_INPUT: i128 = 7_770_006;
    pub const WRONG_MINT_ID: i128 = 7_770_007;
    pub const NOT_BALANCED: i128 = 7_770_008;

    /// A coin holding `amount` units of the token.
    pub fn coin(token_id: Digest, amount: u64) -> Coin {
        let mut state = token_id.values().to_vec();
        state.push(bfe!(amount & 0xffff_ffff));
        state.push(bfe!(amount >> 32));
        Coin {
            type_script_hash: TokenScript.hash(),
            state,
        }
    }

    /// The token id and amount in a coin, if it is a well-formed token coin.
    pub fn read_coin(coin: &Coin) -> Option<(Digest, u64)> {
        if coin.type_script_hash != TokenScript.hash() || coin.state.len() != STATE_LEN {
            return None;
        }
        let id = Digest::new([0, 1, 2, 3, 4].map(|i| coin.state[i]));
        let lo = u32::try_from(coin.state[5].value()).ok()?;
        let hi = u32::try_from(coin.state[6].value()).ok()?;
        let amount = (u64::from(hi) << 32) | u64::from(lo);
        (amount != 0).then_some((id, amount))
    }

    /// The token balances in a UTXO.
    pub fn read_utxo(utxo: &Utxo) -> Vec<(Digest, u64)> {
        utxo.coins().iter().filter_map(Self::read_coin).collect()
    }
}

/// The witness data the program reads from memory.
#[derive(Debug, Clone, BFieldCodec, TasmObject)]
pub struct TokenWitnessMemory {
    pub salted_input_utxos: SaltedUtxos,
    pub salted_output_utxos: SaltedUtxos,

    /// The one token this transaction moves or mints.
    pub token_id: Digest,

    /// 1 if the transaction mints the token, 0 if it only moves it.
    pub is_mint: BFieldElement,
    pub metadata: Digest,
    pub supply: u64,

    /// The kernel's inputs. Needed (and authenticated) only when minting.
    pub kernel_inputs: Vec<RemovalRecord>,
}

impl TokenWitnessMemory {
    pub fn new(
        kernel: &TransactionKernel,
        salted_input_utxos: SaltedUtxos,
        salted_output_utxos: SaltedUtxos,
        token_id: Digest,
        mint: Option<TokenDefinition>,
    ) -> Self {
        let definition = mint.unwrap_or(TokenDefinition {
            metadata: Digest::default(),
            supply: 0,
        });
        Self {
            salted_input_utxos,
            salted_output_utxos,
            token_id,
            is_mint: bfe!(u64::from(mint.is_some())),
            metadata: definition.metadata,
            supply: definition.supply,
            kernel_inputs: mint.map(|_| kernel.inputs.clone()).unwrap_or_default(),
        }
    }

    pub fn nondeterminism(&self, kernel: &TransactionKernel) -> NonDeterminism {
        let mut memory = HashMap::default();
        encode_to_memory(
            &mut memory,
            FIRST_NON_DETERMINISTICALLY_INITIALIZED_MEMORY_ADDRESS,
            self,
        );
        let digests = if self.is_mint == bfe!(0) {
            vec![]
        } else {
            kernel.mast_path(TransactionKernelField::Inputs)
        };
        NonDeterminism::default()
            .with_ram(memory)
            .with_digests(digests)
    }

    pub fn type_script_and_witness(&self, kernel: &TransactionKernel) -> TypeScriptAndWitness {
        TypeScriptAndWitness::new_with_nondeterminism(
            TokenScript.program(),
            self.nondeterminism(kernel),
        )
    }
}

/// The public input consensus gives to every type script.
pub fn type_script_input(
    kernel: &TransactionKernel,
    salted_input_utxos: &SaltedUtxos,
    salted_output_utxos: &SaltedUtxos,
) -> PublicInput {
    let digests = [
        kernel.mast_hash(),
        Tip5::hash(salted_input_utxos),
        Tip5::hash(salted_output_utxos),
    ];
    PublicInput::new(
        digests
            .into_iter()
            .flat_map(|d| d.reversed().values())
            .collect(),
    )
}

impl TritonProgram for TokenScript {
    fn library_and_code(&self) -> (Library, Vec<LabelledInstruction>) {
        const DIGEST: u32 = Digest::LEN as u32;
        let mut library = Library::new();
        let audit = library.import(Box::new(
            VerifyNdSiIntegrity::<TokenWitnessMemory>::default(),
        ));
        let hash_varlen = library.import(Box::new(HashVarlen));
        let merkle_verify = library.import(Box::new(MerkleVerify));
        let u64_add = library.import(Box::new(U64Add));

        // Static memory
        let own_hash = library.kmalloc(DIGEST);
        let kernel_hash = library.kmalloc(DIGEST);
        let token_id = library.kmalloc(DIGEST);
        let sum = library.kmalloc(2);

        let digest_eq = DataType::Digest.compare();
        let u64_eq = DataType::U64.compare();
        let index_set_size = AbsoluteIndexSet::static_length().unwrap();
        let witness = FIRST_NON_DETERMINISTICALLY_INITIALIZED_MEMORY_ADDRESS;

        let inputs_with_size = field_with_size!(TokenWitnessMemory::salted_input_utxos);
        let outputs_with_size = field_with_size!(TokenWitnessMemory::salted_output_utxos);
        let kernel_inputs_with_size = field_with_size!(TokenWitnessMemory::kernel_inputs);
        let field_inputs = field!(TokenWitnessMemory::salted_input_utxos);
        let field_outputs = field!(TokenWitnessMemory::salted_output_utxos);
        let field_kernel_inputs = field!(TokenWitnessMemory::kernel_inputs);
        let field_token_id = field!(TokenWitnessMemory::token_id);
        let field_is_mint = field!(TokenWitnessMemory::is_mint);
        let field_metadata = field!(TokenWitnessMemory::metadata);
        let field_supply = field!(TokenWitnessMemory::supply);
        let field_utxos = field!(SaltedUtxos::utxos);
        let field_coins = field!(Utxo::coins);
        let field_type_script_hash = field!(Coin::type_script_hash);
        let field_state = field!(Coin::state);
        let field_index_set = field!(RemovalRecord::absolute_indices);

        // BEFORE: _ hi lo
        // AFTER:  _ hi lo
        // Crashes unless both limbs are below 2^32. Without this, a limb of
        // "minus one" could balance out newly created tokens.
        let assert_u32_limbs = triton_asm! {
            dup 1 split pop 1 push 0 eq assert error_id {Self::AMOUNT_NOT_U64}
            dup 0 split pop 1 push 0 eq assert error_id {Self::AMOUNT_NOT_U64}
        };

        // BEFORE: _ *salted_utxos size
        // AFTER:  _
        let authenticate_utxos = triton_asm! {
            call {hash_varlen}
            read_io {Digest::LEN}
            {&digest_eq}
            assert error_id {Self::BAD_SALTED_UTXOS}
        };

        let mint = "npt_token_mint";
        let sum_utxos = "npt_token_sum_utxos";
        let utxo_loop = "npt_token_utxo_loop";
        let coin_loop = "npt_token_coin_loop";
        let add_coin = "npt_token_add_coin";

        let code = triton_asm! {
            // The program's own digest is at the bottom of the initial stack.
            dup 15 dup 15 dup 15 dup 15 dup 15
            push {own_hash.write_address()} write_mem {Digest::LEN} pop 1

            read_io {Digest::LEN}
            push {kernel_hash.write_address()} write_mem {Digest::LEN} pop 1

            push {witness} call {audit} pop 1

            push {witness} {&inputs_with_size} {&authenticate_utxos}
            push {witness} {&outputs_with_size} {&authenticate_utxos}
            // _

            push {witness} {&field_token_id}
            addi {Digest::LEN - 1} read_mem {Digest::LEN} pop 1
            push {token_id.write_address()} write_mem {Digest::LEN} pop 1

            push {witness} {&field_inputs} call {sum_utxos}
            // _ [available]

            push {witness} {&field_is_mint} read_mem 1 pop 1
            skiz call {mint}
            // _ [available + minted supply]

            push {witness} {&field_outputs} call {sum_utxos}
            // _ [available + minted supply] [spent]

            {&u64_eq}
            assert error_id {Self::NOT_BALANCED}
            halt

            // BEFORE: _ [available: u64]
            // AFTER:  _ [available + supply: u64]
            {mint}:
                // Authenticate the kernel's inputs against the kernel hash.
                push {kernel_hash.read_address()} read_mem {Digest::LEN} pop 1
                push {TransactionKernel::MAST_HEIGHT}
                push {TransactionKernelField::Inputs as u32}
                push {witness} {&kernel_inputs_with_size}
                call {hash_varlen}
                call {merkle_verify}
                // _ [available]

                push {witness} {&field_supply} addi 1 read_mem 2 pop 1
                {&assert_u32_limbs}
                // _ [available] [supply]

                // Recompute the id: H(H(H(first input), metadata), supply)
                push 0 push 0 push 0
                dup 4 dup 4
                // _ [available] [supply] [supply as digest]

                push {witness} {&field_metadata}
                addi {Digest::LEN - 1} read_mem {Digest::LEN} pop 1
                // _ [available] [supply] [supply as digest] [metadata]

                push {witness} {&field_kernel_inputs}
                read_mem 1 addi 2
                // _ ... num_inputs *input[0]_si
                swap 1 push 0 eq push 0 eq
                assert error_id {Self::MINT_WITHOUT_INPUT}
                addi 1 {&field_index_set}
                push {index_set_size}
                call {hash_varlen}
                // _ [available] [supply] [supply as digest] [metadata] [H(first input)]

                hash hash
                // _ [available] [supply] [id]

                push {token_id.read_address()} read_mem {Digest::LEN} pop 1
                {&digest_eq}
                assert error_id {Self::WRONG_MINT_ID}
                // _ [available] [supply]

                call {u64_add}
                return

            // BEFORE: _ *salted_utxos
            // AFTER:  _ [sum of the token's amounts: u64]
            {sum_utxos}:
                push 0 push 0
                push {sum.write_address()} write_mem 2 pop 1
                {&field_utxos}
                read_mem 1 addi 2
                // _ num_utxos *utxo[0]_si
                call {utxo_loop}
                pop 2
                push {sum.read_address()} read_mem 2 pop 1
                return

            // INVARIANT: _ utxos_left *utxo_si
            {utxo_loop}:
                dup 1 push 0 eq skiz return
                dup 0 addi 1 {&field_coins}
                read_mem 1 addi 2
                // _ utxos_left *utxo_si num_coins *coin[0]_si
                call {coin_loop}
                pop 2
                read_mem 1 addi 2 add
                // _ utxos_left *next_utxo_si
                swap 1 addi -1 swap 1
                recurse

            // INVARIANT: _ coins_left *coin_si
            {coin_loop}:
                dup 1 push 0 eq skiz return
                dup 0 addi 1 {&field_type_script_hash}
                addi {Digest::LEN - 1} read_mem {Digest::LEN} pop 1
                push {own_hash.read_address()} read_mem {Digest::LEN} pop 1
                {&digest_eq}
                skiz call {add_coin}
                read_mem 1 addi 2 add
                swap 1 addi -1 swap 1
                recurse

            // BEFORE: _ *coin_si
            // AFTER:  _ *coin_si
            {add_coin}:
                dup 0 addi 1 {&field_state}
                read_mem 1 addi 1
                // _ *coin_si state_len *state
                swap 1 push {STATE_LEN} eq
                assert error_id {Self::BAD_STATE_LENGTH}
                addi {STATE_LEN} read_mem 2 read_mem {Digest::LEN} pop 1
                // _ *coin_si hi lo [id]
                push {token_id.read_address()} read_mem {Digest::LEN} pop 1
                {&digest_eq}
                assert error_id {Self::MIXED_TOKENS}
                // _ *coin_si hi lo
                {&assert_u32_limbs}
                dup 1 dup 1 add push 0 eq push 0 eq
                assert error_id {Self::ZERO_AMOUNT}
                push {sum.read_address()} read_mem 2 pop 1
                call {u64_add}
                push {sum.write_address()} write_mem 2 pop 1
                return

            {&library.all_imports()}
        };

        (library, code)
    }

    fn hash(&self) -> Digest {
        static HASH: OnceLock<Digest> = OnceLock::new();
        *HASH.get_or_init(|| self.program().hash())
    }
}
