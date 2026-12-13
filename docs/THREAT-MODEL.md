# Threat model

## Assets

Money (in a simulated ledger), delegated authority (grants), the grant signing key and the audit log.

## Assumptions

- The agent is untrusted: prompt injection can make it request any action with any argument.
- The enforcement point is the only path to the tool.
- The host running it, the key store and the database are trusted.
- The grant issuer is honest, though it can make mistakes.

## Threats covered

| Threat | Mitigation |
|---|---|
| Injected instruction leads to an unauthorised payment | Per-transaction limit, counterparty allow-list, approval threshold |
| Privilege escalation through delegation | Delegation can only narrow, checked at issue and at evaluation; property tests |
| Expired or forged token | Short lifetime, Ed25519 signature; tested against `alg: none`, algorithm confusion, unknown key, wrong token type and random input |
| Audit log tampering | Hash chain, `aa audit verify`, external anchor (run manually) |
| Internal failure | Fail-closed: `deny` |

## Not covered

- Cumulative spend, request replay and concurrent budget races.
- Token theft: bearer tokens, no proof of possession or revocation.
- Agent authentication: the `agent` field is declared by the caller.
- Matching declared amount and counterparty against real tool arguments.
- A compromised signing key or host, or a malicious tool acting within its allowed scope.
- Harmful actions that fit inside the grant, or a human approving without reading.
- Deny reasons tell the agent which limit it exceeded.
