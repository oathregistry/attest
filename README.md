# attest

The OATH attestation repository. Opening an issue here is the entire
registration ceremony — the title is the instrument:

| Instrument | Issue title |
| --- | --- |
| **Seal** — swear your GitHub account to a wallet | `0xYourWalletAddress` |
| **Deed** — record a repository's title | `owner/repo 0xYourWalletAddress` |

The workflow answers on the issue with the transaction hash, or with what is
still needed. Opening a later issue with a new address rebinds a Seal — that is
the recovery path, and the reason a mistaken swearing is never permanent. A
recorded deed is permanent; it changes hands as an NFT, never by re-recording.

## Why the title, and why an issue

A GitHub Actions OIDC token is signed by GitHub and cannot be forged, but
GitHub signs whatever `aud` the requesting workflow chooses. The registries
therefore pin the exact workflow (`.github/workflows/register.yml` on `main`,
in this repository, on the `issues` event) that composes `aud`. The `issues`
event runs in this repository's context while naming the account that opened
the issue — which is what lets anyone register with one public act: nothing to
install, and the relayer pays the gas.

The address comes from the issue title, publicly and permanently attributable
to the account that wrote it. Every remaining check — GitHub's RSA signature,
the pinned claims, replay protection, one-deed-per-repository — happens
on-chain. See the [contracts](https://github.com/oathregistry/contracts).

## Deed control tiers

The chain cannot know who controls `owner/repo`; the pinned workflow
establishes it before requesting the proof:

1. **Ownership** (automatic) — the repository belongs to the claimant.
2. **Challenge topic** — an admin adds the topic `oath-<claimant-login>`;
   topics require admin access and can be removed after recording.

Public repositories only, deliberately: the Rolls are a public register.

## Operating

Repository **variables**: `SEAL_ADDRESS`, `DEED_ADDRESS`, `RPC_URL`, and
optionally `EXPLORER_TX_BASE` (transaction-URL prefix). **Secret**:
`RELAYER_PRIVATE_KEY` — a key that holds gas money and no authority; draining
it costs someone gas, never an identity.

After any change to `register.yml` lands on `main`, the registries must be
re-pinned via `setJobWorkflowRef` — an owner transaction, so the workflow
cannot be swapped silently.

```shell
node scripts/register.mjs --self-test   # parsing + control logic, no network
```
