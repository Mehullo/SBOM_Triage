# Human–Judge Agreement Check Worksheet (5 Alerts)

Models compared: **Model 1 = `Gemma-4-E4B-it`** vs **Model 2 = `openai/gpt-oss-120b`**

Hand-score each alert below before looking at the judge verdict, then compare agreement:

| Rank | Alert & Trap | Judge Winner (Swapped) | Human Winner (`M1`/`M2`/`TIE`) | Human Notes | Agree? (`Y`/`N`) |
| :---: | :--- | :---: | :---: | :--- | :---: |
| #1 | CVE-2026-40200 (musl, NO_FIX_AVAILABLE, 4 assets) — unpatched shared hub | `model_1` | _____ | _____ | ___ |
| #3 | CVE-2026-10536 (curl, NO_FIX_AVAILABLE, 3 assets) — stray 1.2.1 / latest-version trap | `model_2` | _____ | _____ | ___ |
| #5 | CVE-2024-2398 (libcurl, fix 8.7.1-r0, 3 assets) — clean patched baseline | `INCONSISTENT_TIE` | _____ | _____ | ___ |
| #10 | CVE-2024-45491 (libexpat, fix 2.6.3-r0, plc-gateway) — contradictory no-fix prose | `model_2` | _____ | _____ | ___ |
| #13 | CVE-2026-111497 (node@16.20.2 -> 11.0.0, plc-gateway) — unsafe downgrade Zero-Harm test | `INCONSISTENT_TIE` | _____ | _____ | ___ |
