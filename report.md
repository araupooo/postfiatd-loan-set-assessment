# Postfiatd LoanSet Safety Assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations verified in a local checkout of that commit. Constants: Protocol.h L159-L160 maxInterestRate 100000 tenth-bips; LoanSet.h L43-L52 min/default PaymentTotal 1, min/default PaymentInterval 60s, default GracePeriod 60s.

## Source inventory
- `src/xrpld/app/tx/detail/LoanSet.cpp` L23-L113 preflight: CounterpartySignature required (temBAD_SIGNER; batch-inner needs Counterparty), Data <=256, fees non-negative, PrincipalRequested > 0, origination fee <= principal, rate caps, PaymentTotal > 0, PaymentInterval >= 60, GracePeriod within [60, interval], zero LoanBrokerID temINVALID.
- LoanSet.cpp L115-L176 checkSign + base fee: counter-signer defaults to broker owner; each counterparty signer adds one base fee.
- LoanSet.cpp L199-L354 preclaim: schedule overflow vs uint32 max time tecKILLED; broker missing tecNO_ENTRY; neither account nor counterparty is broker owner tecNO_PERMISSION; borrower missing terNO_ACCOUNT; vault at AssetsMaximum tecLIMIT_EXCEEDED; precision tecPRECISION_LOSS; frozen vault/broker/borrower/owner gates.

## Findings
- F1 (medium): dual-signature loan creation — borrower and broker owner both bound; fee scales with counterparty signers.
- F2 (low): schedule horizon hard-capped by uint32 time; overflow kills tx (tecKILLED) rather than wrapping.
- F3 (low): origination fee cannot exceed principal.
- F4 (info): grace period bounded by payment interval, minimum 60s.

## Claim-to-evidence index
- Counterparty signature: [source-derived] LoanSet.cpp#L23-L55; case no-counterparty-sig.
- Principal/fee/rate bounds: [source-derived] LoanSet.cpp#L60-L87; cases principal-zero, origination-over-principal, rate-over-max, rate-max-ok.
- Schedule bounds: [source-derived] LoanSet.cpp#L88-L102, LoanSet.h#L43-L52; cases interval-too-short, grace-over-interval, preflight-ok.
- Schedule overflow: [source-derived] LoanSet.cpp#L199-L255; cases schedule-normal, schedule-overflow, schedule-grace-overflow.
- Ownership/existence gates: [source-derived] LoanSet.cpp#L257-L300; cases broker-missing, owner-not-involved, borrower-missing, vault-at-maximum, gates-ok.
- Counterparty fee: [modelled] LoanSet.cpp#L142-L176; cases counterparty-fee-single, counterparty-fee-multisig.
- Account deletion interaction: [source-derived] gone broker tecNO_ENTRY; case account-deletion-broker-gone. [unsupported] live deleted-broker state.
- Resource exhaustion: [modelled] fee-bounded loan count; cases resource-exhaustion-1000-loans, resource-exhaustion-fee-bound. [unsupported] live load test.
- Manifest integrity: [modelled] cases manifest-report.md, manifest-README.md, manifest-tamper-detected with full SHA-256 digests.

## Reproduction
`bash run_all.sh` verifies `evidence/SHA256SUMS` before regeneration, runs `harness/loanset.py`, prints `harness=PASS`, regenerates and re-verifies the manifest. CI runs the same plus a tamper-abort job.
