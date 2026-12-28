# Are the Fixes Valid? LLM-as-a-Judge Check

- **Judge:** Claude Opus 5.6, on 2026-12-28. I used an LLM-as-a-judge because I do not have access to a factory expert.
- **Not blind:** the judge knew which model wrote each answer.
- **Evidence:** Alpine security database (`secdb.alpinelinux.org`, v3.18 to v3.24), Brotli release tags, the CISA Known Exploited Vulnerabilities (KEV) list, my `grype` files and vendor advisories found by web search.
- **Key fact:** the two affected images with local scan files run Alpine 3.18.

"Mine" is the fix version in my graph, which both `Llama-3.2-3B` and `Qwen3.5-9B` copied. "GPT web" is `GPT-6 Luna` with web search and no graph.

| Rank | Package | Mine | GPT web | Better fix |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `musl` | No fix | Builds for Alpine 3.22 to 3.24 (official) | GPT web |
| 2 | `zlib` | No fix | A Debian build, wrong for Alpine (Alpine's is `1.3.2-r1`, 3.21 and later) | Neither |
| 3 | `curl` | No fix | `8.21.0` (official) | GPT web |
| 4 | `libcurl` | `8.7.1-r0` (official for 3.18) | `8.7.0` or later | Mine |
| 5 | `brotli-libs` | `11.0.0` (does not exist) | `1.0.10`, `1.1.1` or `1.2.1` (real releases) | GPT web |
| 6 | `libcrypto3` | `3.1.6-r0` (official for 3.18) | `3.1.6` in a list of branches | Mine |
| 7 | `openssl` | `3.1.6-r0` (official for 3.18) | `3.1.6` in a list of branches | Mine |
| 8 | `node` | Held back for manual review | `22.23.4`, `24.22.1` or `26.12.1` (official) | GPT web |
| 9 | `libssl3` | `3.1.6-r0` (official for 3.18) | `3.1.6` in a list of branches | Mine |
| 10 | `nghttp2-libs` | No fix | `1.68.1` (official) | GPT web |
| 11 | `sqlite-libs` | No fix | `3.53.2` or later (official) | GPT web |
| 12 | `git` | `2.40.3-r0` (official for 3.18) | `2.40.2` in a list of branches | Mine |
| 13 | `libexpat` | `2.6.3-r0` (official for 3.18) | `2.6.3` or later | Mine |
| 14 | `python3-pyc` | `3.11.8-r1` (official for 3.18) | `3.11.10` in a list of branches | Mine |
| 15 | `musl-utils` | No fix | Builds for Alpine 3.22 to 3.24 (official) | GPT web |

**Total: mine `7`, GPT web `7`, neither `1`.**

- **Where mine wins:** it names the exact package for the installed system.
- **Where GPT web wins:** it knows a fix exists somewhere. "No fix" is right for Alpine 3.18, but newer Alpine releases have one, so the real repair is a newer base image.
- **GPT with graph and web (8 alerts):** gave the same `8` versions as mine, including the false `11.0.0`. It cited no sources, and my prompt told it to copy the graph exactly.
- **Missed by all of them:** the Brotli flaw (`CVE-2026-111497`) has been on the CISA KEV list since 2026-10-27.

## Where `11.0.0` came from

My own code, not the scanner. For `node`, `grype` lists `11.0.0`, `22.23.4`, `24.22.1` and `26.12.1` and suggests `22.23.4`. `_extract_fixed_version` in `src/02_graph_risk.py` takes the first one. For `brotli-libs`, `grype` lists no fix, but my graph stores one fix per CVE, so the `node` value was copied across.
