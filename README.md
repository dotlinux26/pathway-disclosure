# CVE-2026-150220: Pathway Live Data Framework (`pathwaycom/pathway`) `PyObjectWrapper` Untrusted Deserialization (CWE-502 / RCE)

Public coordinated-disclosure reference for **CVE-2026-150220**, an unpatched Remote Code Execution (RCE) vulnerability in the **Pathway** framework ([Pathway Live Data Framework](https://pathway.com/), GitHub: [`pathwaycom/pathway`](https://github.com/pathwaycom/pathway), PyPI: [`pathway`](https://pypi.org/project/pathway/)).

- **CVE ID:** [`CVE-2026-150220`](https://www.cve.org/CVERecord?id=CVE-2026-150220)
- **VulnCheck Advisory:** [Pathway 0.17.0 - 0.34.0 RCE via PyObjectWrapper Deserialization](https://www.vulncheck.com/advisories/pathway-0.17.0-0.34.0-rce-via-pyobjectwrapper-deserialization)
- **Researcher / Credit:** `dotlinux26` (Nguyen Duc Canh / `canhnguyen26`)
- **Affected Package & Versions:** `pathway` (`>= 0.17.0, <= 0.34.0`, unpatched on `main` as of `2026-12-10`)
- **Primary CWE:** CWE-502 (Deserialization of Untrusted Data)
- **Secondary CWE:** CWE-184 (Incomplete List of Disallowed Inputs)
- **CVSS v4.0 (CNA / VulnCheck):** `7.7 (High)` - `CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- **CVSS v3.1 (Researcher Estimate):** `8.8 (High)` - `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (`9.8 Critical` when the input connector accepts unauthenticated writes)
- **Original Gists:**
  - Technical Advisory & Harness: https://gist.github.com/dotlinux26/e2f6352989904eac928fdb27e233bb5b
  - End-to-End PoC (`pathway==0.32.1`): https://gist.github.com/dotlinux26/a7881fe96da2974b496bfab622c399be

## Summary

Pathway's Rust-native input connectors (JSON/JSONL, CSV/DSV, Parquet/Delta, Postgres `bytea`, MSSQL `varbinary`, Kafka/S3) deserialize `pw.PyObjectWrapper` schema columns via `parse_bincoded_value` (`src/connectors/data_format/mod.rs`) using `bincode::deserialize::<Value>` and pass the attacker-controlled payload to Python's `pickle.loads` (`src/engine/py_object_wrapper.rs`).

Because `bincode` is non-self-describing and no cryptographic signature, allowlist, or trusted-input boundary is enforced, an attacker who can write a single cell value to an ingested source can execute arbitrary Python code inside the Pathway engine process.

See:
- [ADVISORY.md](./ADVISORY.md) - Full root-cause analysis, affected connector paths, threat model, and bincode harness.
- [POC-E2E.md](./POC-E2E.md) - End-to-end reproduction against shipped `pathway==0.32.1`.

## Mitigation / Workaround

Until Pathway ships cryptographic verification (such as the HMAC signature design discussed by the maintainer on 2026-09-16):

1. Do **not** declare `pw.PyObjectWrapper` columns on input schemas reading from untrusted or externally writable sources (Kafka/Redpanda topics, shared S3/object-store buckets, shared files, or untrusted database tables).
2. Restrict write access to any intermediate storage holding `PyObjectWrapper` values strictly to trusted Pathway engine processes.

## Disclosure & Maintainer Communication Timeline

*(Transport headers and raw `.eml` files are intentionally omitted per standard CVD hygiene; key dates and technical confirmations are preserved below.)*

- **2026-08-11:** Initial private vulnerability report (`v0.32.1` + `master` commit `e58b8148e91e7883b797383802861dbc5384f5ee`) and end-to-end PoC sent privately to Pathway (`contact@pathway.com`).
- **2026-08-16 / 2026-08-20 / 2026-09-09:** Follow-ups sent regarding receipt, attribution clarification, and disclosure status.
- **2026-09-16:** Pathway engineer Sergey Kulik (`sergey@pathway.com`, *"I work on the Pathway framework"*) independently confirmed the vulnerability and arbitrary code execution impact (*"If a connector reads a PyObjectWrapper value from a source, and an attacker controls the bytes of that value, they can indeed cause arbitrary code to run in the engine process"*), stated an HMAC-based fix was in progress, and requested keeping the issue private until release.
- **2026-09-16 / 2026-09-17:** Requested researcher credit and CVE coordination; VulnCheck (`wsparks@vulncheck.com`, submission `8c72363e-4814-4324-a326-cc1801836694`) confirmed willingness to assign a CVE once a public reference is available.
- **2026-10-06:** VulnCheck advised allowing additional time under its **120-day** disclosure timeline (ending **2026-12-09**).
- **2026-11-05 / 2026-11-06:** Reviewed Pathway `v0.33.1`; `src/engine/py_object_wrapper.rs` remained unpatched with no HMAC check. No further response received from Pathway since `2026-09-16`.
- **2026-12-08:** Pathway released `v0.34.0` (`2992ef5fde4776b4f5f6da25bbfa8a8506d0b491`); `CHANGELOG.md` and `src/engine/py_object_wrapper.rs` still contain no `PyObjectWrapper` / HMAC fix.
- **2026-12-09:** 120-day coordinated disclosure window elapsed.
- **2026-12-10:** Verified `src/engine/py_object_wrapper.rs` on `pathwaycom/pathway` `main` still has no commits since `2026-07-31` (`89d0433ff4d4d85ed292ddd3e9d6b6c9b7e7b012`), and `parse_bincoded_value` (`src/connectors/data_format/mod.rs`) still passes decoded bytes straight to `bincode::deserialize::<Value>` -> `pickle.loads`. Published this repository and flipped both Gists to public for CVE assignment.
- **2026-12-14:** VulnCheck officially assigned and published **CVE-2026-150220** covering `pathway >= 0.17.0, <= 0.34.0` (CVSS v4.0 `7.7 High`), crediting `dotlinux26 (Nguyen Duc Canh)`, and published the [VulnCheck Advisory](https://www.vulncheck.com/advisories/pathway-0.17.0-0.34.0-rce-via-pyobjectwrapper-deserialization).
