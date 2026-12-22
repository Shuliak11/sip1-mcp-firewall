# @shuliak-corp/sip1-mcp - Zero-Egress MCP Firewall

[![npm](https://img.shields.io/npm/v/@shuliak-corp/sip1-mcp.svg)](https://www.npmjs.com/package/@shuliak-corp/sip1-mcp) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16690/badge)](https://www.bestpractices.dev/projects/16690)

Local zero-egress JSON-RPC 2.0 STDIO firewall and security MCP server for VS Code, GitHub Copilot, Cursor, Claude, Windsurf, Codex CLI, and Cline. Pure Node.js `>=20` ESM with **0 runtime npm dependencies**, **0 outbound network sockets**, and **251/251** automated security and NIST SP 800-38G Rev. 1 FF1 checks.

> Want to inspect `.mcp.json` or `SKILL.md` without installing Node? Use the air-gapped browser analyzer (`CSP connect-src 'none'`): [shuliak.dev/grader](https://shuliak.dev/grader?src=gh-mcp).

<!-- mcp-name: io.github.Shuliak11/sip1-mcp-firewall -->

## Quickstart: VS Code & GitHub Copilot (`serve`)

Runs 100% locally with **no API keys, no account, and no network calls**. Add to `.mcp.json` (workspace) or `~/.copilot/mcp-config.json`:

```json
{
  "servers": {
    "sip1-firewall": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@shuliak-corp/sip1-mcp@3.1.0", "serve"]
    }
  }
}
```

For Claude Code CLI:

```bash
claude mcp add sip1 -- npx -y @shuliak-corp/sip1-mcp@3.1.0 serve
```

Standalone desktop `.mcpb` bundles (v3.1.0 with `SHA256SUMS`) are available on [GitHub Releases](https://github.com/Shuliak11/sip1-mcp-firewall/releases/tag/v3.1.0).

## Wrapping an Upstream MCP Server (`wrap`)

Place `sip1-mcp wrap` in front of any STDIO MCP server to enforce RFC 8785 JCS schema pinning, SQL/shell AST checks, and in-RAM NIST FF1 PAN/IBAN tokenization before frames reach the model:

```json
{
  "servers": {
    "protected-fs": {
      "type": "stdio",
      "command": "npx",
      "args": [
        "-y", "@shuliak-corp/sip1-mcp@3.1.0",
        "wrap", "--server", "filesystem",
        "--", "npx", "-y",
        "@modelcontextprotocol/server-filesystem",
        "."
      ]
    }
  }
}
```

Optional flags for `wrap`: `--server <name>`, `--dir <path>`, `--no-isep` (disable local ISEP hash-chain logging), `--warrant <token>`.

## Exposed MCP Tools & Prompts (`serve` Mode)

| MCP Tool | Purpose |
| :--- | :--- |
| `sip_audit_workspace` | Static zero-egress audit of local IDE MCP configs (SIP-R01..R04) |
| `sip_classify_action_guard` | AST blast-radius classification for SQL/shell/SSRF tool calls |
| `sip_pseudonymize_payload` | In-RAM NIST SP 800-38G FF1 Luhn PAN & IBAN MOD-97 twins |
| `sip_isep_ledger_status` | Inspect local ISEP v3.0 hash-chain ledger integrity |
| `sip_zero_egress_selftest` | Run 9/9 NIST FF1 CAVP vectors and 0-socket self-test |
| `sip_list_sector_packs` | List built-in FinTech, HIPAA, Legal, and Enterprise rule packs |
| `sip_read_protected_file` | Read `.docx/.xlsx/.odt/.pdf/HL7/FHIR` with two-phase FF1 masking |
| `sip_save_restored_document` | Atomically restore in-session FF1 twins back to real values |

**Built-in MCP Prompts:** `hipaa-chart-summary`, `legal-contract-review`, `finance-ledger-audit`, `compliance-certificate`.

## CLI Reference & Environment Variables

```bash
# Read-only security scan of local MCP configs
npx -y @shuliak-corp/sip1-mcp@3.1.0 audit

# 3-second isolated sandbox showcase
npx -y @shuliak-corp/sip1-mcp@3.1.0 demo

# Create & verify RFC 8785 + Ed25519 schema lock
npx -y @shuliak-corp/sip1-mcp@3.1.0 lock
npx -y @shuliak-corp/sip1-mcp@3.1.0 verify-lock
```

**Common Flags:** `--dir <path>`, `--no-global`, `--json`, `--sarif`, `--no-color`, `--version`, `--help`.

| Environment Variable | Required | Description |
| :--- | :---: | :--- |
| `SIP_LICENSE_KEY` | No | Optional offline Ed25519 `SIP3` token (aliases: `SIP_LICENSE_TOKEN`, `SHULIAK_LICENSE_TOKEN`) |
| `SIP_WARRANT_TOKEN` | No | Optional 1-shot Ed25519 warrant token for `wrap` / `guard` |
| `SIP_CUSTODIAN_PRIVATE_KEY_PEM` | No | Optional custodian Ed25519 PEM for hardware-pinned signing |
| `SIP_PROJECT_DIR` | No | Workspace root override (also reads `CLAUDE_PROJECT_DIR`, `CURSOR_PROJECT_DIR`) |
| `NO_COLOR` | No | Disable ANSI terminal colors |

## How `shield --apply` and `--rollback` Modify Local Configs

`sip1-mcp shield` is **read-only (`--dry-run`) by default**. It never modifies any IDE configuration file unless you explicitly pass `--apply`:

```bash
# Preview planned config edits (zero disk writes)
npx -y @shuliak-corp/sip1-mcp@3.1.0 shield --dry-run
# Apply STDIO wrapper with atomic backups
npx -y @shuliak-corp/sip1-mcp@3.1.0 shield --apply
# Restore exact original bytes & file permissions
npx -y @shuliak-corp/sip1-mcp@3.1.0 shield --rollback
```

- **Supported Clients (9):** Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, OpenAI Codex CLI (TOML), Devin Desktop, Cline, and GitHub Copilot (pass `--no-global` to restrict strictly to the current workspace).
- **What Changes:** Only MCP server launch entries in discovered JSON/JSONC or TOML configs are wrapped to invoke `sip1-mcp wrap` locally over STDIO. No keys or file contents are sent over the network.
- **Atomic Backups (`0o600`):** Before editing any file, `src/stage1/auto-shield.mjs` creates `.sip/shield-backups/` (`mode 0o700`), writes the exact original bytes (`mode 0o600`), and records original paths, file modes, and SHA-256 digests in `.sip/shield-manifest.json` (`mode 0o600`).
- **Verified Rollback:** `shield --rollback` checks each backup against its recorded `origSha256` before atomically restoring original bytes and permissions. Similarly, `lock` saves `*.sip-backup-<timestamp>` (`mode 0o600`) before touching lock or hook files.

## Licensing & Commercial Features

All source code in this repository is licensed under the **[Apache License 2.0](./LICENSE)**. The open-core CLI and MCP server run locally with **no license key required**.

Optional commercial offline Ed25519 tokens (`SIP_LICENSE_KEY`, signed by SHULIAK Root key `AZ9wSMieP72MvUUTcxHaCE0ssL0eLXENyRgKRvPV7Qg`, zero phone-home) enable organizational seat licensing and countersigned compliance/fleet outputs:

| Tier (`sip1-mcp --help`) | Included Scope | Runtime Key Required |
| :--- | :--- | :---: |
| **Free Open-Core** (`$0`, Apache-2.0) | `demo`, `audit`, `shield`, `lock`, `verify-lock`, `wrap`, `serve` (8 tools, 4 prompts), `bench`, local evaluation & watermarked `attest --preview` | No |
| **Runtime SecOps** (`PRO_SECOPS`, 5 seats, `$79/mo`) | Commercial team seat license for `guard`, `warrant`, `undo`, `canary`, `finops`, `audit --signed-receipt` + `fleet-verify` | `fleet-verify` |
| **Compliance Shield** (`COMPLIANCE`, 25 seats, `$299/mo`) | Unwatermarked Root-countersigned `attest` & ISEP exports, `prove`, `verify-cert`, `aibom`, `init-ci` | Unwatermarked `attest` |
| **Enterprise Sovereign** (`ENTERPRISE`, 250 seats, `$990/mo`) | `mdm-export` (Jamf/Intune/Kandji) & Root-countersigned `fleet-verify` | `mdm-export`, `fleet-verify` |

Commercial COTS licenses are billed via Paddle Merchant of Record (delivered "AS IS", automated software only, non-QSA / non-CPA / non-HIPAA BA): [shuliak.dev/pricing](https://shuliak.dev/pricing?src=gh-mcp). Activate offline via:

```bash
npx -y @shuliak-corp/sip1-mcp@3.1.0 activate --key "<SIP3_TOKEN>"
```

## Related Tools

- **Air-Gapped Config Grader:** [shuliak.dev/grader](https://shuliak.dev/grader?src=gh-mcp) (browser-only, `connect-src 'none'`)
- **Offline Certificate Verifier:** [shuliak.dev/verify](https://shuliak.dev/verify)
- **Server-Side C99 Binary Document Engine (ScalarLock Omni):** For backend PDF/XLSX/DOCX/SQLite sanitization (16-28ms in O(1) RAM, Python/Go/Rust/Java/.NET/Node FFI), test the live gVisor sandbox at [workbench.shuliak.dev](https://workbench.shuliak.dev).

## Standards, Security & Citations

- **IETF Internet-Draft:** [draft-shuliak-sip-zero-egress-01](https://datatracker.ietf.org/doc/draft-shuliak-sip-zero-egress/)
- **CERN Zenodo DOIs:** [10.5281/zenodo.24159380](https://doi.org/10.5281/zenodo.24159380) | [24650238](https://doi.org/10.5281/zenodo.24650238) | [24650247](https://doi.org/10.5281/zenodo.24650247) | [24665672](https://doi.org/10.5281/zenodo.24665672)
- **Elsevier SSRN:** [#7704879](https://ssrn.com/abstract=7704879) | [#7767379](https://ssrn.com/abstract=7767379)
- **OpenSSF Best Practices:** [Badge #16690](https://www.bestpractices.dev/projects/16690) | **ORCID:** [0009-0005-1272-0368](https://orcid.org/0009-0005-1272-0368)
- **Author:** Dmitrii Shuliak (`hq@shuliak.dev`)
