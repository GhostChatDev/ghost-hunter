# Review guides

Twelve guides for looking at code by hand, for a person or an AI agent. Each one says where to look, what to ask, what
counts as proof, what is often a false alarm, how to fix it and how to test the fix. They contain no attack payloads and
never ask you to test a live system.

| Guide | Topic |
|---|---|
| [authentication-sessions](authentication-sessions/SKILL.md) | Authentication and sessions |
| [authorization-tenant-isolation](authorization-tenant-isolation/SKILL.md) | Authorization and tenant isolation |
| [api-input-validation](api-input-validation/SKILL.md) | API input validation |
| [injection-output-encoding](injection-output-encoding/SKILL.md) | Injection and output encoding |
| [secrets-configuration](secrets-configuration/SKILL.md) | Secrets and configuration |
| [cryptography-data-protection](cryptography-data-protection/SKILL.md) | Cryptography and data protection |
| [ssrf-outbound-requests](ssrf-outbound-requests/SKILL.md) | Outbound requests and SSRF |
| [file-upload-path-handling](file-upload-path-handling/SKILL.md) | File uploads and path handling |
| [dependency-supply-chain](dependency-supply-chain/SKILL.md) | Dependencies and supply chain |
| [ci-cd-workflows](ci-cd-workflows/SKILL.md) | CI/CD workflows |
| [business-logic-abuse-limits](business-logic-abuse-limits/SKILL.md) | Business logic and abuse limits |
| [ai-agent-tool-safety](ai-agent-tool-safety/SKILL.md) | AI agent and tool safety |

Pick the ones that match the code. A guide is not a scanner: following it does not prove that code is safe.

The first four topics come from the [build specification](../docs/build-specification.md). Its list stops there, so the
other eight were chosen while building.

To use them with an agent that reads `SKILL.md` files, copy the folders you want into its skills folder.
