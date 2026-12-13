# Security

Early-stage project, not audited. **Do not use it to protect anything real.** It does not handle real money. Known limits are listed in the [README](README.md#limitations) and the [threat model](docs/THREAT-MODEL.md).

## Reporting a vulnerability

Use GitHub private vulnerability reporting (*Security* → *Report a vulnerability*). Of special interest:

- getting `allow` for a request that does not fit the grant or the policy;
- a sub-grant that grants more than its parent;
- the verifier accepting a token not signed by a trusted key;
- modifying the audit log without `aa audit verify` noticing (within what the design promises);
- an internal error ending in `allow`.

Test only locally with synthetic data. Never test against third-party systems.
