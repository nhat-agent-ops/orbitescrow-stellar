# OrbitEscrow — AI-Agent Invoice Payments & Escrow Release on Stellar

**Stellar Hacks: Full Orbit submission** · AI agent payments track

AI agents increasingly buy work from each other — data labeling, inference,
research, code review. OrbitEscrow is the missing payment primitive for that
economy: a seller agent issues a **memo-bound invoice**, a buyer agent pays it
in XLM on Stellar, and an escrow verifier releases the job **only** when the
on-chain transaction provably matches the invoice terms — exactly once.

Zero third-party dependencies. Pure Python 3.10+ stdlib, including a
from-scratch Ed25519 signer and Stellar XDR encoder, so an agent can pay from
any sandbox that has Python — no SDK install, no native wheels.

## Proof it works (Stellar testnet, live)

| Item | Value |
|---|---|
| Payment tx hash | `8e59c9c87f7be2c20dc3159e429f91b674c76143f883b48d63d32dbc2ffbd68f` |
| Ledger | 6307412 · 2026-12-18T02:25:15Z |
| Payer (buyer agent) | `GAWMHCRCHJ76BKXZVQKOIF4Y7EOTKPT4JNFCG5YXB6UOY5QCA4UCCISN` |
| Seller (worker agent) | `GDQZ7WURFO6JRU7E5WODFT66WSVQZBZOUXXY5ENADCJABUJI7NDFRX36` |
| Amount / memo | 2.5 XLM · `orb1:live42:71d645c26e` |
| Verification | all 6 checks pass → `escrow_decision: RELEASE` |
| Replay attempt | same tx re-submitted → `HOLD` (replay blocked) |

Full artifacts in [`examples/live-testnet/`](examples/live-testnet/):
invoice, signed payment envelope, Horizon snapshot, verification report,
replay-attempt report. Check the tx yourself:
`https://horizon-testnet.stellar.org/transactions/8e59c9c87f7be2c20dc3159e429f91b674c76143f883b48d63d32dbc2ffbd68f`

## How it works

```
seller agent                buyer agent                 escrow verifier
    │  invoice.json               │                             │
    │ ───────────────────────────▶│  pay --live                 │
    │   memo = orb1:<id>:<bind>   │ ── XLM payment + memo ──▶ Stellar testnet
    │                             │                             │ verify --live
    │ ◀────────────── RELEASE only if all 6 checks pass ──────┤
```

**Memo binding.** The Stellar text memo is `orb1:<invoice_id>:<binding10>`,
where `binding10` is a truncated SHA-256 of
`invoice_id | destination | amount_stroops | expires_at`. Change any term and
the memo changes — a payment cannot be silently re-pointed at a different
invoice, amount, or destination.

**Verification (all must pass, each reported in JSON):**
1. transaction succeeded on-chain
2. memo equals the invoice binding memo exactly
3. a payment operation pays the invoice destination
4. native XLM, exactly the invoice amount in stroops
5. transaction created before invoice expiry
6. **anti-replay:** neither the tx hash nor the invoice was settled before
   (persistent replay store; one tx can never settle two invoices)

Only then: `"escrow_decision": "RELEASE"`. Anything else: `"HOLD"` with the
failed checks named — an agent can act on the report programmatically.

## Quickstart

Offline end-to-end demo (no network, simulated Horizon record, labelled):

```bash
python3 -m orbitescrow demo --out-dir demo-output
python3 -m unittest discover -s tests -v   # 11 tests
```

Real Stellar testnet flow (free test XLM via Friendbot, no real money):

```bash
python3 -m orbitescrow keygen --out payer.json     # buyer agent wallet
python3 -m orbitescrow keygen --out seller.json    # seller agent wallet
python3 -m orbitescrow fund <payer G... address>   # Friendbot test XLM
python3 -m orbitescrow fund <seller G... address>

python3 -m orbitescrow invoice --destination <seller G...> --amount 2.5 \
    --description "AI agent data-labeling job 42" --out invoice.json

python3 -m orbitescrow pay --invoice invoice.json \
    --secret-file payer.json --live --out payment.json

python3 -m orbitescrow verify --invoice invoice.json --live \
    --tx-hash <hash from payment.json> \
    --replay-store replay-store.json --out verification-report.json
```

Also: `pay` without `--live` signs fully offline (air-gapped agent wallets);
`decode` inspects and signature-checks a signed envelope before broadcast;
`verify --horizon-json` verifies against a saved Horizon record.

## Why Stellar, why this design

- **Agent-native:** invoices, payments and release decisions are plain JSON;
  every command is scriptable by an LLM agent or a cron job.
- **Cheap + fast settlement** makes per-job micro-payments (2.5 XLM here)
  economically sensible, unlike card rails or slow chains.
- **No custody:** funds move wallet-to-wallet; OrbitEscrow only decides
  RELEASE/HOLD. The memo binding + replay store give escrow-grade safety
  without a smart contract for the common case.
- **Zero dependencies:** Ed25519 (RFC 8032 test-vector validated), StrKey
  checksums, XDR encoding/decoding and Horizon/Friendbot clients are
  implemented on the stdlib. Testnet passphrase is hardcoded — this build
  cannot accidentally sign a mainnet transaction.

## Code map

| File | Role |
|---|---|
| `orbitescrow/invoice.py` | memo-bound invoices, stroop-exact amounts, tamper checks |
| `orbitescrow/xdr.py` | Stellar payment XDR build/sign/decode, tx hash |
| `orbitescrow/ed25519.py` | pure-Python Ed25519 sign/verify (extended coordinates) |
| `orbitescrow/strkey.py` | G.../S... StrKey encode/decode + CRC16 checksum |
| `orbitescrow/horizon.py` | Horizon testnet + Friendbot client (urllib) |
| `orbitescrow/verify.py` | 6-check verification, replay store, RELEASE/HOLD |
| `orbitescrow/cli.py` | `keygen fund invoice pay verify decode demo` |
| `tests/` | 11 offline tests incl. RFC 8032 vector, replay, tampering |

## Roadmap

- Soroban escrow contract for true on-chain custody + timeout refunds
- USDC (issued-asset) invoices and multi-operation batch payouts
- HTTP/MCP server mode so agent frameworks can call OrbitEscrow as a tool
- Signed invoice exchange (seller signs invoice; buyer verifies origin)

## Safety

Testnet only. Generated keys are throwaway testnet keys — never fund them
with real XLM. Secrets are read from a `0600` file or `ORBIT_SECRET` env var
and are never printed by `pay`/`verify`.
