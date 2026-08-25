---
name: Record a Deed
about: Record on-chain title for a repository you control.
title: "owner/repo 0xYourWalletAddressHere"
---

Replace the title with the repository and the wallet that should hold its deed,
separated by a space, then submit.

Control is established one of two ways:

1. **Ownership** — the repository belongs to the account opening this issue.
2. **Challenge topic** — a repository admin adds the topic `oath-<your-login>`
   to the repository, then you open this issue. The topic can be removed the
   moment the deed is recorded.

The workflow verifies control, requests a GitHub-signed proof naming your wallet,
and relays the transaction. The issue body is ignored.
