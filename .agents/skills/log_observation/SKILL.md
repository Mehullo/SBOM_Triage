---
name: log_observation
description: Log a limitation, bug pattern, or improvement idea into LIMITATIONS.md, and log key observations or design decisions into OBSERVATIONS.md, using crisp 9th-grade British English bullet points with minimal jargon and full forms for uncommon technical terms.
---

# Log Observation Skill (`log_observation`)

Whenever the user invokes `log_observation` or asks to record a limitation, edge case, potential improvement, key observation, or design decision during the sprint, follow these exact rules.

## 1. Strict Writing Rules

* **British English Only:** Always use British spelling (*optimise, prioritise, quantised, summarise, analyse, behaviour, serialise, catalogue, licence, centre*).
* **9th-Grade English Level:** Write short, direct sentences that any bright 14–15-year-old can understand immediately. No academic fluff or long paragraphs.
* **Minimal Technical Wording:** Use technical words only when necessary. If a term is not well known, write its full form the first time it appears in that entry—for example:
  * *Software Bill of Materials (SBOM)*
  * *Common Vulnerabilities and Exposures (CVE)*
  * *Small Language Model (SLM)*
  * *Graph-Retrieval-Augmented Generation (GraphRAG)*
  * *Programmable Logic Controller (PLC)*
* **Crisp Bullet Points Only:** Every logged item must follow the exact 3-bullet format below.

## 2. Routing: Which File to Append To

* **Limitation, bug pattern, or improvement idea** → append to `LIMITATIONS.md`
* **Key observation, verified finding, or design decision** → append to `OBSERVATIONS.md`
* **Metric definition, benchmark result, or professor-facing key note** → append to `METRICS_AND_DECISIONS.md`
* If the item fits more than one file (or the user asks for multiple), append the relevant entry to **each** file.

Create the target file with a simple heading (`# Observations & Key Decisions`, `# Limitations & Potential Improvements`, or `# Key Metrics & Important Things to Note`) if it does not exist yet.

## 3. Exact Entry Formats

### For `LIMITATIONS.md`

```markdown
### [Number]. [Short, Plain-English Title] *(Logged: YYYY-MM-DD)*
- **What we saw:** [1 crisp sentence describing the exact issue, gap, or test result.]
- **Why it matters:** [1 crisp sentence explaining how this affects a real factory engineer or the Warwick project.]
- **How to improve it later:** [1 crisp sentence giving a concrete fix for v2.0 or the 10-week Warwick internship.]
```

### For `OBSERVATIONS.md`

```markdown
### [Number]. [Short, Plain-English Title] *(Logged: YYYY-MM-DD)*
- **What we saw:** [1 crisp sentence describing the exact finding, number, or choice.]
- **Why it matters:** [1 crisp sentence explaining why this matters for a real factory or the Warwick brief.]
- **Decision / next step:** [1 crisp sentence stating what we decided to do next because of this.]
```

## 4. Agent Behaviour After Logging

1. Append the entry cleanly without modifying earlier entries.
2. Show the user the exact 3-bullet entry (or entries) you just added so they can review it in seconds.
