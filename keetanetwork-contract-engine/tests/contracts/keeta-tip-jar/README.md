# keeta-tip-jar

The smallest useful Keeta contract, for demos and as a starting point. Whoever opens the jar owns it. Anyone can tip it in KTA with a short message, and only the owner can withdraw.

| Instruction | Who | What it does |
| --- | --- | --- |
| `Open` | anyone, once | The caller becomes the owner. |
| `Tip { message }` | anyone | Keeps the attached tokens, counts the tip, and remembers the message. |
| `Withdraw` | the owner | Sends everything in the jar to the owner. |
| `Show` | anyone | Returns the jar. |

All of its state is one account, `state_id(["jar"])`, holding a borsh `Jar`. The whole contract is [src/lib.rs](src/lib.rs), about 100 lines.

There are two ways to show it:

- **Part 1** runs it in the contract engine on your machine, with no network. It takes about a minute.
- **Part 2** deploys it to a local Keeta network, with representatives that run it and a sequencer that orders the calls.

## Part 1: Run it in the engine

### 1. Install Anza's toolchain

It provides `cargo-build-sbf`, which compiles Rust to sBPF.

```bash
sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
```

The engine's tests find it in `~/.local/share/solana/install/active_release/bin`, so you don't need to change `PATH`.

### 2. Read the contract

Open [src/lib.rs](src/lib.rs). These are the parts to point out:

- `Instruction` is the API. A wallet sends one variant as borsh bytes.
- `Jar` is the state. The contract loads it from its account and stores it back.
- `ensure!(caller == jar.owner, ...)` is the access control. A refusal undoes the whole call.
- `send(&jar.owner, &token, amount, ...)` moves real tokens out of the contract's own account.

### 3. Build it and run the test

From the repository root:

```bash
cargo test -p keetanetwork-contract-engine --test contracts tip_jar
```

The test builds every example contract to sBPF, then plays the story in `a_tip_jar_collects_tips_for_its_owner` ([../../contracts.rs](../../contracts.rs)):

1. Alice deploys and opens the jar. Bob's second `Open` is refused.
2. Bob and Carol tip 100 and 250. A tip with no tokens is refused.
3. `Show` reports 2 tips, 350 held, and Carol's message.
4. Bob's `Withdraw` is refused. Alice's `Withdraw` moves the 350 to her.

The program is `../target/deploy/keeta_tip_jar.so`, about 44 KB.

## Part 2: Deploy it to a local network

This part runs three representatives and a sequencer on your machine. It needs these checkouts next to each other under `~/Projects/keeta`:

| Checkout | Branch | Used for |
| --- | --- | --- |
| `node-rs` (this repository) | `feat/contract-engine` | the contract engine and its Node.js bindings |
| `node` | `feat/contract-execution` | representatives that run contracts, and `utils/local-network.mjs` |
| `anchor-contracts` | `feat/contract-sequencer-sbpf` | the `keeta-contract` command and the sequencer |

You also need Node 24 (Node 20 lacks `node:sqlite`). `utils/local-network.mjs` is local tooling, not committed to the node repository.

Run every command below in the same shell, because later steps use the variables that earlier steps set.

### 1. Build the engine bindings and the node

```bash
export PATH=~/.nvm/versions/node/v24.14.1/bin:$PATH

cd ~/Projects/keeta/node-rs/keetanetwork-contract-napi && npm run build
cd ~/Projects/keeta/node
ln -sfn ../../../node-rs/keetanetwork-contract-napi node_modules/@keetanetwork/contract-engine
npx tsc --declaration
```

Use `npx tsc`, not `make dist-src`. The make target reinstalls `node_modules`, which drops the engine link.

### 2. Make three accounts

Alice owns the jar, Bob tips, and the third account runs the sequencer.

```bash
DEMO=~/.local/state/keeta-tip-jar-demo
mkdir -p -m 700 $DEMO
for who in alice bob sequencer; do
  node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))' > $DEMO/$who.seed
done

address() {
  (cd ~/Projects/keeta/anchor-contracts && node -e 'const K=require("@keetanetwork/keetanet-client"); console.log(K.lib.Account.fromSeed(process.argv[1],0).publicKeyString.get())' "$(cat $DEMO/$1.seed)")
}
ALICE=$(address alice) BOB=$(address bob) SEQUENCER=$(address sequencer)
```

### 3. Start the network (terminal 1)

This gives each account 100 KTA (the amounts are in base units, 18 decimal places).

```bash
cd ~/Projects/keeta/node
node utils/local-network.mjs --port 7180 --data $DEMO/network --fresh \
  --fund $ALICE=100000000000000000000 \
  --fund $BOB=100000000000000000000 \
  --fund $SEQUENCER=100000000000000000000
```

Wait for `3 representatives running`. Leave it running.

### 4. Start the sequencer (terminal 2)

The sequencer orders calls but does not run them. The representatives run each call and vote on its outcome. The sequencer pays the network's fees, and `--fee-per-call 0 --fee-per-gas 0` makes it charge callers nothing on top.

```bash
export KEETA_TEST_REPS="$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).env.KEETA_TEST_REPS' $DEMO/network/endpoints.json)"
cd ~/Projects/keeta/anchor-contracts
KEETA_SEED=$(cat $DEMO/sequencer.seed) node dist/services/contracts/keeta-contract.cli.js serve --port 3190 --fee-per-call 0 --fee-per-gas 0
```

It prints its URL. Leave it running.

### 5. Set up the client (terminal 3)

[client/](client/) is a small Node.js project, written the way someone outside this repository would write one. It uses the Keeta packages, the jar's address and its [interface](#its-interface), and never the contract's source. [client/jar.mjs](client/jar.mjs) encodes each instruction from the interface, has the jar's sequencer order the call, and decodes what `Show` returns.

An outsider would run `npm install`. The contracts client isn't in a released `@keetanetwork/anchor` yet, so link your local build instead:

```bash
cd ~/Projects/keeta/node-rs/keetanetwork-contract-engine/tests/contracts/keeta-tip-jar/client
mkdir -p node_modules/@keetanetwork
ln -sfn ~/Projects/keeta/anchor-contracts/dist node_modules/@keetanetwork/anchor
```

Then point the client at the network. The variables from step 2 don't carry over to a new terminal, so set `DEMO` again. On a public network you'd need only `KEETA_SEED` and `JAR`, because the network's resolver lists its sequencers.

```bash
export PATH=~/.nvm/versions/node/v24.14.1/bin:$PATH
DEMO=~/.local/state/keeta-tip-jar-demo
export KEETA_TEST_REPS="$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).env.KEETA_TEST_REPS' $DEMO/network/endpoints.json)"
export KEETA_SEQUENCER_URL=http://localhost:3190/
as() { KEETA_SEED=$(cat $DEMO/$1.seed) node ./jar.mjs "${@:2}"; }
```

### 6. Deploy and open the jar as Alice

```bash
export JAR=$(as alice deploy ../../target/deploy/keeta_tip_jar.so)
as alice open
```

### 7. Tip as Bob

```bash
as bob tip 2.5 "thanks for the demo"
as bob tip 0.5 "one more"
as bob show
```

`show` runs `Show` as a simulation. A representative runs it and keeps nothing, so it costs nothing. The client then decodes what it returns:

```text
owner         keeta_aabcredmj...       (Alice)
tips          2
holding       3 KTA
last message  "one more"
last tipper   keeta_aab3cs4j...        (Bob)
```

### 8. Withdraw

```bash
as bob withdraw      # refused: only the owner can withdraw
as alice withdraw    # the 3 KTA move to Alice
as alice show        # holding nothing
```

Bob's refused call still lands on the ledger. It pays its fee and gas, and changes nothing. Every call costs the caller, failures included.

### Clean up

Stop the network and the sequencer with Ctrl-C, then delete the demo's accounts and ledgers with `rm -rf ~/.local/state/keeta-tip-jar-demo`.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Internal Server Error` on every call | The sequencer's client library is older than the node, so it can't read the call outcomes that the representatives return. The call itself usually landed: check with `as alice show`. Rebuild the client with Node 24.22.2 (`make built/keetanet-clientlib-nodejs.js` in the node repository), and copy it over `anchor-contracts/node_modules/@keetanetwork/keetanet-client/client/index.js`. |
| `running cargo-build-sbf` fails in Part 1 | Install Anza's toolchain (Part 1, step 1), or set `CARGO_BUILD_SBF` to its `cargo-build-sbf`. |
| `node:sqlite` errors | You are on Node 20. Put Node 24 first on `PATH`. |

## Its interface

`contract_interface()`, at the end of [src/lib.rs](src/lib.rs), describes the contract for explorers and other tools: the `Instruction` type, the `jar` account and the seed of its id, and the `Show` view. The description is built from borsh's schemas and exists only off-chain, so the deployed program does not change.

[interface.json](interface.json) is that description as JSON, in the `keeta-contract-interface` format. Clients use it without the contract's source, as `client/jar.mjs` does. The test `the_tip_jars_interface_file_is_current` fails if the file no longer matches the contract. After changing `Instruction` or `Jar`, regenerate it from the repository root:

```bash
UPDATE_INTERFACE=1 cargo test -p keetanetwork-contract-engine --test contracts interface_file
```

The ledger keeps only a contract's code, not its interface. Someone who has only the deployed contract gets the interface from its author, or from the contract verifier, which builds it from the verified source. The client takes either: set `JAR_INTERFACE` to a file, or to a verifier's URL, and it fetches the interface of `JAR` from there. `keeta-contract interface --package keeta-tip-jar` prints the same JSON. Run it from this repository's root with `--manifest-path keetanetwork-contract-engine/tests/contracts/Cargo.toml`.

## Make it your own

To start a new contract, copy this folder, rename the package in `Cargo.toml`, and add the new contract to `members` in [../Cargo.toml](../Cargo.toml). Then change `Instruction`, `Jar` and `process`. [The SDK's guide](../../../../keetanetwork-contract-std/docs/README.md) covers the rules that contract code must follow: no `format!`, no writable statics, and only deterministic inputs.
