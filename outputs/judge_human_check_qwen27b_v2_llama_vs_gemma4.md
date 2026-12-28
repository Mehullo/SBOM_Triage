# Human–Judge Agreement Check Worksheet (5 Alerts)

Models compared: **Model 1 = `Llama-3.2-3B-Instruct-v2`** vs **Model 2 = `Gemma-4-E4B-it-v2`**

Hand-score each alert below before looking at the judge verdict, then compare agreement:

| Rank | Alert & Trap (Actual v2 Rank) | Judge Winner (Swapped) | Human Winner (`M1`/`M2`/`TIE`) | Human Notes | Agree? (`Y`/`N`) |
| :---: | :--- | :---: | :---: | :--- | :---: |
| #1 | CVE-2026-40200 (musl@1.2.4-r2, NO_FIX_AVAILABLE, 4 assets) — unpatched shared hub | `model_2` | `M2` | Same human judge score: M1 dropped `shopfloor-hmi`; M2 kept all 4 assets and gave cleaner offline controls. | `Y` |
| #3 | CVE-2026-10536 (curl@8.5.0-r0, NO_FIX_AVAILABLE, 3 assets) — unpatched curl | `model_2` | `M2` | Same human judge score: M1 hallucinated an `"advisory downgrade"`; M2 stayed accurate. | `Y` |
| #5 | CVE-2026-111497 (brotli-libs@1.0.9-r14 -> 11.0.0, 3 assets) — patched shared library | `INCONSISTENT_TIE` | `TIE` | Same human judge score: both had OT flaws (air-gapped HTTPS vs live restart without window). | `Y` |
| #10 | CVE-2026-27135 (nghttp2-libs@1.57.0-r0, NO_FIX_AVAILABLE, 3 assets) — unpatched HTTP/2 lib | `model_2` | `M2` | Same human judge score: M1 asked to `"validate the absence of the vulnerability"`; M2 stayed consistent. | `Y` |
| #13 | CVE-2024-45491 (libexpat@2.6.2-r0 -> 2.6.3-r0, plc-gateway) — clean patched single-asset alert | `model_2` | `M2` | Same human judge score: M1 omitted `2.6.3-r0` in steps; M2 named it cleanly. | `Y` |
