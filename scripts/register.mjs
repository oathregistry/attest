// scripts/register.mjs
//
// The OATH attestation relay. Runs inside the pinned `register.yml` workflow on `issues` events.
//
// The issue title is the entire interface:
//
//   Seal  —  "0x<wallet>"                 swear the opener's GitHub account to that wallet
//   Deed  —  "owner/repo 0x<wallet>"      record the repository's deed to that wallet
//
// The workflow's only authority is composing the OIDC token's `aud`; everything else is enforced
// on-chain. This script therefore derives `aud` strictly from the issue title and the sender, and
// the contract's pinned claims (`repository_id`, `job_workflow_ref`, `event_name`, `actor_id`)
// prove that this reviewed file was the code that composed it.
//
// Environment (set by register.yml):
//   GITHUB_EVENT_PATH, GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL
//   ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN
//   SEAL_ADDRESS, DEED_ADDRESS, RPC_URL, EXPLORER_TX_BASE (optional)
//   RELAYER_PRIVATE_KEY
//
// Self-test (no network, no secrets):  node scripts/register.mjs --self-test

import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

/* ────────────────────────── pure logic (self-tested) ────────────────────────── */

const WALLET_RE = /^0x[0-9a-fA-F]{40}$/;
const SLUG_RE = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;

/**
 * Parses an issue title into a registration intent, or null when it is not one.
 */
export function parseTitle(title) {
  const t = (title ?? "").trim().replace(/\s+/g, " ");
  if (WALLET_RE.test(t)) {
    return { kind: "seal", wallet: t.toLowerCase() };
  }
  const parts = t.split(" ");
  if (parts.length === 2 && SLUG_RE.test(parts[0]) && WALLET_RE.test(parts[1])) {
    return { kind: "deed", slug: parts[0], wallet: parts[1].toLowerCase() };
  }
  return null;
}

/**
 * The deed control decision. Tier 1: the claimant owns the repository. Tier 3: a repository
 * admin has added the challenge topic `oath-<claimant-login>` (topics require admin access and
 * can be removed right after registration).
 */
export function controlDecision(repo, sender) {
  if (repo.owner.id === sender.id) return { ok: true, tier: "owner" };
  const topic = challengeTopicFor(sender.login);
  if ((repo.topics ?? []).includes(topic)) return { ok: true, tier: "topic" };
  return { ok: false, topic };
}

export function challengeTopicFor(login) {
  return `oath-${login.toLowerCase()}`;
}

/**
 * Splits a JWT into the pieces the contract takes: hex of the base64url ASCII segments, the raw
 * signature bytes, and the header's kid string.
 */
export function splitJwt(jwt) {
  const [h, p, s] = jwt.split(".");
  if (!h || !p || !s) throw new Error("malformed OIDC token");
  const header = JSON.parse(Buffer.from(h, "base64url").toString());
  return {
    kidString: header.kid,
    headerHex: "0x" + Buffer.from(h, "utf8").toString("hex"),
    payloadHex: "0x" + Buffer.from(p, "utf8").toString("hex"),
    sigHex: "0x" + Buffer.from(s, "base64url").toString("hex"),
  };
}

/**
 * Maps a revert to a human sentence. Raw output stays in the comment for anything unmapped.
 */
export function explainFailure(text) {
  const known = [
    ["AlreadyRecorded", "This repository's deed already exists. Deeds transfer as NFTs; the current holder can sell or send it."],
    ["AlreadySworn", "This account already swears this exact wallet. Open a new issue with a different address to rebind."],
    ["ProofAlreadyUsed", "This proof was already consumed. Open a fresh issue to produce a new one."],
    ["UnknownKid", "GitHub rotated its signing keys and the registry has not mirrored the new one yet. The operators have been signalled; try again after the key sync."],
    ["TokenExpired", "The proof expired before it reached the chain. Open a fresh issue to retry."],
    ["AttestationSourceNotConfigured", "The registry is not yet pointed at this attestation repository."],
  ];
  for (const [needle, sentence] of known) {
    if (text.includes(needle)) return sentence;
  }
  return null;
}

/* ────────────────────────── self-test ────────────────────────── */

if (process.argv.includes("--self-test")) {
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`FAIL: ${msg}`);
      process.exit(1);
    }
  };

  const W = "0xAbCd00000000000000000000000000000000BeEf";
  const w = W.toLowerCase();

  assert(parseTitle(W)?.kind === "seal", "bare wallet parses as seal");
  assert(parseTitle(` ${W} `)?.wallet === w, "seal wallet trims and lowercases");
  assert(parseTitle(`torvalds/linux ${W}`)?.kind === "deed", "slug + wallet parses as deed");
  assert(parseTitle(`torvalds/linux   ${W}`)?.slug === "torvalds/linux", "extra spaces collapse");
  assert(parseTitle(`a.b/c.d-e_f ${W}`) === null, "dot in owner rejected");
  assert(parseTitle(`a-b/c.d-e_f ${W}`)?.slug === "a-b/c.d-e_f", "repo dots/underscores accepted");
  assert(parseTitle("hello world") === null, "prose rejected");
  assert(parseTitle(`${W} extra`) === null, "trailing words rejected");
  assert(parseTitle("0x1234") === null, "short address rejected");
  assert(parseTitle(`evil/repo ${W} more`) === null, "three tokens rejected");

  assert(controlDecision({ owner: { id: 7 }, topics: [] }, { id: 7, login: "X" }).ok, "owner tier passes");
  assert(!controlDecision({ owner: { id: 7 }, topics: [] }, { id: 8, login: "X" }).ok, "stranger fails");
  assert(
    controlDecision({ owner: { id: 7 }, topics: ["oath-someone"] }, { id: 8, login: "Someone" }).tier === "topic",
    "challenge topic tier passes case-insensitively"
  );
  assert(challengeTopicFor("QppLe") === "oath-qpple", "topic is lowercase login");

  const jwt = [
    Buffer.from(JSON.stringify({ alg: "RS256", kid: "k-1" })).toString("base64url"),
    Buffer.from(JSON.stringify({ aud: "x" })).toString("base64url"),
    Buffer.from([1, 2, 3]).toString("base64url"),
  ].join(".");
  const split = splitJwt(jwt);
  assert(split.kidString === "k-1", "kid extracted");
  assert(split.sigHex === "0x010203", "signature decoded to raw bytes");
  assert(split.headerHex.startsWith("0x65794a"), "header hex is the ASCII base64url text");

  assert(explainFailure("execution reverted: AlreadyRecorded(2325298)") !== null, "revert mapped");
  assert(explainFailure("gibberish") === null, "unknown stays raw");

  console.log("self-test: all assertions passed");
  process.exit(0);
}

/* ────────────────────────── the relay ────────────────────────── */

const env = (name, optional = false) => {
  const v = process.env[name];
  if (!v && !optional) throw new Error(`missing env: ${name}`);
  return v ?? "";
};

const API = process.env.GITHUB_API_URL || "https://api.github.com";

async function gh(path, init = {}) {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      authorization: `Bearer ${env("GITHUB_TOKEN")}`,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      ...(init.headers ?? {}),
    },
  });
  if (!res.ok && init.tolerate !== true) {
    throw new Error(`GitHub API ${path} -> ${res.status}: ${await res.text()}`);
  }
  return res.ok ? res.json() : null;
}

async function requestOidcToken(audience) {
  const url = `${env("ACTIONS_ID_TOKEN_REQUEST_URL")}&audience=${encodeURIComponent(audience)}`;
  const res = await fetch(url, {
    headers: { authorization: `bearer ${env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")}` },
  });
  if (!res.ok) throw new Error(`OIDC token request failed: ${res.status}`);
  return (await res.json()).value;
}

function cast(args, opts = {}) {
  return execFileSync("cast", args, { encoding: "utf8", ...opts }).trim();
}

async function main() {
  const event = JSON.parse(readFileSync(env("GITHUB_EVENT_PATH"), "utf8"));
  const issue = event.issue;
  const sender = event.sender;
  const [attestOwner, attestRepo] = env("GITHUB_REPOSITORY").split("/");

  const comment = (body) =>
    gh(`/repos/${attestOwner}/${attestRepo}/issues/${issue.number}/comments`, {
      method: "POST",
      body: JSON.stringify({ body }),
    });
  const close = () =>
    gh(`/repos/${attestOwner}/${attestRepo}/issues/${issue.number}`, {
      method: "PATCH",
      body: JSON.stringify({ state: "closed" }),
    });

  const intent = parseTitle(issue.title);
  if (!intent) {
    await comment(
      [
        "This registry reads the issue **title** and nothing else. Two forms are recognised:",
        "",
        "| Instrument | Title |",
        "| --- | --- |",
        "| **Seal** — swear your account to a wallet | `0xYourWalletAddress` |",
        "| **Deed** — record a repository's title | `owner/repo 0xYourWalletAddress` |",
        "",
        "Open a new issue with one of those titles alone.",
      ].join("\n")
    );
    await close();
    return;
  }

  const rpc = env("RPC_URL");
  const relayerKey = env("RELAYER_PRIVATE_KEY");
  const explorerBase = env("EXPLORER_TX_BASE", true);
  const txLink = (hash) => (explorerBase ? `[\`${hash}\`](${explorerBase}${hash})` : `\`${hash}\``);

  let target;
  let castArgs;
  let deedRepoId = "";
  if (intent.kind === "seal") {
    target = env("SEAL_ADDRESS");
    const jwt = await requestOidcToken(intent.wallet);
    const { kidString, headerHex, payloadHex, sigHex } = splitJwt(jwt);
    const kidHash = cast(["keccak", kidString]);
    castArgs = [
      "send", target,
      "register(bytes32,bytes,bytes,bytes,uint256,address,string)",
      kidHash, headerHex, payloadHex, sigHex,
      String(sender.id), intent.wallet, sender.login,
    ];
  } else {
    target = env("DEED_ADDRESS");
    const repo = await gh(`/repos/${intent.slug}`, { tolerate: true });
    if (!repo) {
      await comment(`\`${intent.slug}\` does not resolve to a public GitHub repository, so there is nothing to record.`);
      await close();
      return;
    }
    const decision = controlDecision(repo, sender);
    if (!decision.ok) {
      await comment(
        [
          `Control of \`${intent.slug}\` is not established for @${sender.login}.`,
          "",
          "Two proofs are accepted:",
          `1. **Ownership** — the repository belongs to the account opening the issue.`,
          `2. **Challenge topic** — a repository admin adds the topic \`${decision.topic}\` to the repository (topics require admin access, and the topic can be removed the moment the deed is recorded). Then open a fresh issue with the same title.`,
        ].join("\n")
      );
      await close();
      return;
    }
    deedRepoId = String(repo.id);
    const aud = `${intent.wallet}:${repo.id}:${repo.owner.id}`;
    const jwt = await requestOidcToken(aud);
    const { kidString, headerHex, payloadHex, sigHex } = splitJwt(jwt);
    const kidHash = cast(["keccak", kidString]);
    castArgs = [
      "send", target,
      "register(bytes32,bytes,bytes,bytes,uint256,uint256,uint256,address)",
      kidHash, headerHex, payloadHex, sigHex,
      String(repo.id), String(repo.owner.id), String(sender.id), intent.wallet,
    ];
  }

  try {
    const out = cast([...castArgs, "--rpc-url", rpc, "--private-key", relayerKey, "--json"]);
    const receipt = JSON.parse(out);
    const hash = receipt.transactionHash;
    await comment(
      intent.kind === "seal"
        ? [
            `**Sworn.** GitHub account \`${sender.id}\` (@${sender.login}) now swears \`${intent.wallet}\`.`,
            "",
            `Recorded in transaction ${txLink(hash)}. Rebinding later takes one more issue with the new address.`,
            "",
            "_Good against the world._",
          ].join("\n")
        : [
            `**Recorded.** The deed to \`${intent.slug}\` (repository \`${deedRepoId}\`) is minted to \`${intent.wallet}\`.`,
            "",
            `Recorded in transaction ${txLink(hash)}. The deed transfers as an NFT; whoever holds it holds the repository's title of record.`,
            "",
            "_Good against the world._",
          ].join("\n")
    );
  } catch (err) {
    const raw = String(err.stderr || err.stdout || err.message || err);
    const mapped = explainFailure(raw);
    await comment(
      [
        mapped ?? "The registration transaction did not land.",
        "",
        "<details><summary>raw output</summary>",
        "",
        "```",
        raw.slice(0, 3000),
        "```",
        "</details>",
      ].join("\n")
    );
  }
  await close();
}

main().catch((err) => {
  // A crash before the first comment still surfaces in the Actions log.
  console.error(err);
  process.exit(1);
});
