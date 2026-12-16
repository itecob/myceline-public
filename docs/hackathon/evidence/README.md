# Evidence directory

Keep private, non-public submission evidence here unless the repository is intentionally made public.

Do **not** commit:

- API keys
- Session cookies
- Billing information
- Personal email addresses
- Private customer or machine data

Do save:

- Redacted Nexus dashboard screenshots
- Timestamped session references
- Native `nexus chatgpt status --json` and `nexus chatgpt usage --json` output
- A copy of the Nexus usage ledger
- Notes explaining what each proof file demonstrates

Raw native evidence belongs in `.private-evidence/`, which is git-ignored. Do not commit raw usage exports to a public repository.


## Hash-only manifest

The public hash-only commitment is `docs/hackathon/evidence/evidence-manifest.json`. It contains no raw session IDs, local paths, or screenshots; it lets organizers verify the private bundle once submitted.
