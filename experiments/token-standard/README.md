# Token standard prototype

**Experimental and unaudited. Do not use it for anything of value.** It is not
part of the wallet app, and it has not been discussed with or endorsed by the
Neptune developers.

One Neptune type script for tokens and NFTs, written in Triton assembly
(`src/lib.rs`). Nodes check type scripts by hash, so it needs no change to the
network rules. Script hash:

```
2f4ec4a42b2d09ee17be73250833344458f2c89c9a60256b383381ce876ec7147e1bcc3a06560fa9
```

## Rules

A token coin's state is 7 field elements: the token id (5) and the amount as a
`u64` (2, low limb first).

- **Transfer:** tokens in = tokens out.
- **Mint:** the whole supply is created in one transaction. The id is
  `H(H(H(index set of the first input), metadata), supply)`. An input can be
  spent only once, so nobody, including the creator, can mint more later.
- **NFT:** a token with a supply of 1.
- Amounts must be proper `u64` values above zero, and sums must not overflow.
- A transaction can move only one kind of token, next to ordinary NPT.

The `metadata` digest should commit to the name, symbol, decimals and image. The
format of that metadata, and where it is stored, is not defined yet.

## Tests

```bash
RUST_MIN_STACK=16777216 cargo test
```

The tests cover the rules, attempts to break them, and a mint and a transfer
proven for real and accepted by Neptune's own transaction verifier under
softfork epsilon. The token proof takes 2^14 rows; the wallet's limit for phones
is 2^17.

## Regtest

`regtest.sh` starts a throwaway Neptune node on this machine and runs
`examples/regtest.rs` against it. It needs optimized builds of `neptune-core` and
`neptune-cli` 0.21.0:

```bash
./regtest.sh /path/to/directory/with/both
```

On 2026-12-23 all steps passed. Mined into blocks: a mint of 1000 tokens, a send
of 300 with 700 in change, a second send by the recipient, an NFT mint and an NFT
send. Refused by the node: repeating the mint, and spending the same tokens twice.
Refused by the token script before submission: making 1001 tokens out of 1000, and
copying the NFT. The node could not have caught those two itself, because regtest
does not check proofs.

When building transactions, note that `PrimitiveWitness::validate` in
neptune-consensus 0.21.0 expects type scripts ordered by outputs, then inputs, while
the `CollectTypeScripts` proof uses inputs, then outputs.

## Known limits

- Not audited. A mistake could allow counterfeit tokens or lock coins forever.
- Only run on a private regtest network, where proofs are fake. Producing the
  single proof that a real block needs, with this script in it, is untested.
- Wallets that do not know this script ignore the whole UTXO, including any NPT
  in it. Never put NPT in the same UTXO as a token.
- No deliberate burning, no swaps of two tokens in one transaction, and no way to
  mint more later.
- A transaction sent from a phone shows other nodes that it uses this script,
  though not which token or how much.
- Anyone can mint a token with the same name as another. Only the id tells them
  apart.
- The hash depends on the exact program. Freeze it before anyone uses it.
