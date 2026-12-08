# @shuliak-corp/sip1-mcp -- SHULIAK SIP-1 v3.1.0 Zero-Egress AI & MCP Firewall

[![SIP-1 Zero-Egress Grade](https://shuliak.dev/badge/sip1/sip1-mcp.svg)](https://shuliak.dev/grader)
[![Top-85 npm MCP AST Dataset](https://img.shields.io/badge/Zenodo_Top--85_MCP_AST-10.5281%2Fzenodo.24665672-0284C7)](https://doi.org/10.5281/zenodo.24665672)
[![CERN Zenodo DOI](https://img.shields.io/badge/CERN_Zenodo_DOI-10.5281%2Fzenodo.24650238-0A66C2)](https://doi.org/10.5281/zenodo.24650238)
[![IETF Draft](https://img.shields.io/badge/IETF_Draft-draft--shuliak--sip--zero--egress--01-1D4ED8)](https://datatracker.ietf.org/doc/draft-shuliak-sip-zero-egress/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16690/badge)](https://www.bestpractices.dev/en/projects/16690)
[![npm version](https://img.shields.io/npm/v/@shuliak-corp/sip1-mcp.svg)](https://www.npmjs.com/package/@shuliak-corp/sip1-mcp)
[![NIST CAVP](https://img.shields.io/badge/NIST_SP_800--38G_FF1-9%2F9_CAVP_Verified-059669)](https://shuliak.dev)

**Zero-egress local JSON-RPC 2.0 STDIO firewall** built in pure Node.js >=20 ESM with **0 runtime dependencies**, **0 outbound network sockets**, and **251/251 deterministic OpenSSL & Red-Team tests passing**.

- **Zero-Egress Browser Grader (`connect-src 'none'`):** [https://shuliak.dev/grader](https://shuliak.dev/grader) | **Live Simulator:** [https://shuliak.dev/console](https://shuliak.dev/console) | **Embedded OEM SDK:** [https://shuliak.dev/oem](https://shuliak.dev/oem)
- **IETF Internet-Draft:** [draft-shuliak-sip-zero-egress-01](https://datatracker.ietf.org/doc/draft-shuliak-sip-zero-egress/)
- **CERN Zenodo Corpus (4 DOIs):** [Top-85 npm MCP AST Dataset 10.5281/zenodo.24665672](https://doi.org/10.5281/zenodo.24665672) | [v3.1.0 Monograph 10.5281/zenodo.24650238](https://doi.org/10.5281/zenodo.24650238) | [Adversarial Corpus 10.5281/zenodo.24650247](https://doi.org/10.5281/zenodo.24650247) | [Baseline 24159380](https://doi.org/10.5281/zenodo.24159380)
- **Elsevier SSRN:** [Abstract #7767379](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7767379) & [#7704879](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7704879)
- **Ecosystem & Archive:** [MCPServers.org](https://mcpservers.org/servers/shuliak11/sip1-mcp-firewall) | [Glama Grade A](https://glama.ai/mcp/servers/Shuliak11/sip1-mcp-firewall) | [Software Heritage SWHID](https://archive.softwareheritage.org/swh:1:rev:4436228be8c4cf27c3e4992dd7cf765fd420fccb)
- **Author:** [ORCID 0009-0005-1272-0368](https://orcid.org/0009-0005-1272-0368) | [Google Scholar](https://scholar.google.com/citations?user=GrpUW9IAAAAJ) | **X:** [@Shuliak_dev](https://x.com/Shuliak_dev)

<!-- mcp-name: io.github.Shuliak11/sip1-mcp-firewall -->

## Gold Master v3.1.0 Capabilities

- **9/9 NIST SP 800-38G Rev. 1 (FF1) CAVP:** Bit-exact 10-round Feistel twins for PAN (Visa, MC, Amex, Discover 6011, Mir, Diners), ISO-7064 IBAN (radix-10 & radix-36 cycle-walk), ISO VIN, and ICAO 9303 MRZ passports with two-phase slot isolation.
- **Office & Clinical Bridge (`serve`):** Native `node:zlib` zero-dep parser for `.docx`, `.xlsx`, `.odt`, `.pdf`, `HL7 v2` (`PID|`), `FHIR R4`, CSV, Markdown, and JSONL with header co-reference (`PATIENT_01`, `PARTY_A`/`PARTY_B`) and Excel DDE formula neutralization.
- **Comment-Safe Auto-Shield (`shield --apply` / `--rollback`):** Byte-offset JSONC/TOML patcher preserving 100% of comments across 12 local AI clients (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, GitHub Copilot, OpenAI Codex TOML, Devin, Cline, Roo Code, Gemini CLI, Zed).
- **IFC Trifecta Bus & Blast-Radius Guard:** Blocks destructive SQL/shell/IAM ops (`SIP-W01..W03`), enforces `0x07` Ed25519 one-shot warrants, session spend cap (`SIP-F01`), 4-call retry halt (`SIP-F02`), and `>100 KiB` spill guard (`SIP-F03`).
- **RFC 9162 Merkle Proofs & MDM Fleet:** `prove` generates signed `0x0B` inclusion `PATH` and consistency `PROOF` bundles; `mdm-export` / `fleet-verify` deploy macOS `.mobileconfig` and Windows Intune policies up to 250 seats.

## 1-Click Claude Desktop Bundles (`.mcpb` v0.3)

- [Enterprise All-Sectors](https://github.com/Shuliak11/sip1-mcp-firewall/releases/download/v3.1.0/sip1-enterprise-all-3.1.0.mcpb)
- [Healthcare HIPAA Safe Harbor](https://github.com/Shuliak11/sip1-mcp-firewall/releases/download/v3.1.0/sip1-hipaa-clinical-3.1.0.mcpb)
- [Legal & Tax IRS Sec. 7216](https://github.com/Shuliak11/sip1-mcp-firewall/releases/download/v3.1.0/sip1-legal-tax-3.1.0.mcpb)
- [FinTech PCI DSS & DORA](https://github.com/Shuliak11/sip1-mcp-firewall/releases/download/v3.1.0/sip1-pci-dora-3.1.0.mcpb)

## Quickstart (macOS, Windows & Linux)

```bash
# 1. Audit 12 local AI IDE configs offline (0 sockets)
npx -y @shuliak-corp/sip1-mcp@3.1.0 audit

# 2. Run 3-second local firewall demo
npx -y @shuliak-corp/sip1-mcp@3.1.0 demo

# 3. Wrap IDE configs safely (reversible)
npx -y @shuliak-corp/sip1-mcp@3.1.0 shield --apply

# 4. Export signed preview PDF & RFC 9162 proof
npx -y @shuliak-corp/sip1-mcp@3.1.0 attest --preview
npx -y @shuliak-corp/sip1-mcp@3.1.0 prove --seq 1
```

## Offline Licensing & Verification

Community Open-Core is **Apache-2.0**. Commercial workstation keys (`SIP_LICENSE_KEY`) are offline Ed25519 tokens anchored to Sovereign Root Public Key `AZ9wSMieP72MvUUTcxHaCE0ssL0eLXENyRgKRvPV7Qg`:

```bash
npx -y @shuliak-corp/sip1-mcp@3.1.0 activate --key "<TOKEN>"
```

Verify certificates offline at [https://shuliak.dev/verify](https://shuliak.dev/verify). Contributions require [CLA.md](./CLA.md). Automated COTS software only (non-CPA, non-QSA, non-HIPAA BA).
