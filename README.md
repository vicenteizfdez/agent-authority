# agent-authority

**An authorisation layer for AI agents.** It sits between an agent and its tools (payments included) and decides, with verifiable rules, whether a specific action is authorised right now.

Prompt injection will happen. The goal here is to limit what an injected agent can do.

## Features

- Pure, deterministic decision engine: `allow`, `deny` or `needs_approval`, with every reason and a stable reason code.
- YAML policy, deny by default.
- Delegation that can only narrow authority, checked when signing and again when evaluating.
- Short-lived grants as Ed25519-signed JWTs, with `act` (RFC 8693) and `authorization_details` (RFC 9396).
- Hash-chained audit log (canonical JSON, RFC 8785) with `aa audit verify`.
- Fail-closed: an internal error, or an audit log that cannot be written, means `deny`.
- CLI `aa`: `keys generate`, `grant issue`, `grant show`, `decide`, `audit verify`, `audit anchor`, `policy test`.

## Try it

Requires Python 3.12+. CLI messages are in Spanish.

```bash
make setup   # creates a venv in ~/.venvs/agent-authority and installs dependencies
make test    # linter, type checks and tests

aa keys generate
aa policy test examples/payments_demo/anchor_cases.yaml
aa audit verify
```

The demo scenario is an invoice with a hidden instruction asking the agent to pay 9,800 EUR to an unknown IBAN. See [`examples/payments_demo/anchor_cases.yaml`](examples/payments_demo/anchor_cases.yaml). These cases check that the engine decides as expected; they do not measure effectiveness against real attacks.

## Limitations

Early-stage project (v0.0.1), not audited by third parties. **Do not use it to protect anything real.**

- Cumulative spend is not tracked: `daily_budget` and `max_uses` only apply if the caller supplies usage.
- Repeated requests (`request_id`) are not rejected, and `needs_approval` has no approval queue.
- Tokens are bearer tokens with no revocation; they expire after at most one hour.
- The amount and counterparty declared by the caller are not matched against the real tool arguments.
- Truncating or rewriting the whole audit log is only detected against an anchor stored out of the attacker's reach.
- No protection against a compromised signing key or host.

See the [threat model](docs/THREAT-MODEL.md) and [security policy](SECURITY.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
