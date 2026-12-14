# data

| Path | What it is | In git |
|---|---|---|
| `sources.yaml` | the public sources, their licenses and which paths are pulled | yes |
| `manifest.json` | the commit pulled from each source and its license check | yes |
| `licenses/` | each source's license file, copied as pulled | yes |
| `reference/nist_800_53_r5_ids.json` | 800-53 Rev 5 control IDs and whether each is withdrawn, from NIST OSCAL (public domain) | yes |
| `raw/` | the pulled repos (about 117 MB) | no, run `make data` |
| `interim/` | one JSON Lines file per source (about 6 MB) | no, run `make inventory` |

Sources used: NIST OSCAL content (public domain and CC0), macOS Security
Compliance Project (CC BY 4.0, Apple vendor descriptions left out),
ComplianceAsCode (BSD-3-Clause), Trivy checks (MIT), KICS (Apache-2.0),
Checkov (Apache-2.0). Left out on purpose: SCF, CIS Benchmarks, ISO 27001 and
SOC 2 text, because their licenses do not allow training use.
