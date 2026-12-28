# quotient-seal

Seal a file from a computer for people in a Quotient Qfolder. The computer encrypts and uploads it; the Owner approves it by scanning a code with the Terminal app on their phone.

```
$ quotient-seal "Quarterly report.pdf" --folder Family --to alice --to bob
Sealing Quarterly report.pdf (1.2 MB, application/pdf) in Family
for alice, bob and the Owner (eric).
Encrypting…
Uploading… 100%
█▀▀▀▀▀█ ▄▀▄ █▀▀▀▀▀█
…                         (a QR code)

Open the Terminal app on your phone and scan this code, or point your camera at it.
Check the file name and the people, then tap Seal.

Link: quotient://seal?v=1&sid=…&id=…&h=…
Waiting for the Owner's phone. …
Sealed. It's in Family. File id 6f1c….
```

## What it does

A sealed file is end-to-end encrypted: only the people it is for can open it, on their phones. Sealing has two halves, and this tool does the first:

1. **This computer** reads who in the Qfolder can receive sealed files, checks each person's signed Encryption key itself, encrypts the file for them **and for the Owner** (age v1), and writes a small **seal request** (the file's name, type, size, the people, and the hashes of the encrypted file and of its header), encrypted to the Owner alone. It uploads both to the Owner's Mainframe with an access key, then shows a QR code.
2. **The Owner's phone** scans the code, checks the request against the code and against what the Mainframe holds, shows the file name, size and people, and on **Seal** signs and approves it. Only the phone holds the Owner's Quotient ID, so nothing is sealed without it.

The file never passes through the phone, and the recovery phrase never leaves it. Once sealed it is an ordinary sealed file: the people it is for open it in the Terminal app as usual.

The design is ecosystem ADR 0012 ("Seal requests"); the wire format is pinned there and in the Mainframe's API documentation.

## Install

Node.js 22 or later.

Once published, always name the exact version, so you (or your agent) run the release you checked and not whatever is newest on npm that day:

```sh
npx quotient-seal@<version> …               # such as npx quotient-seal@0.1.0 folders
npm install -g quotient-seal@<version>      # or install it once
```

The package ships its lockfile (`npm-shrinkwrap.json`), so npm installs exactly the dependency versions the release was tested with, down to the dependencies of dependencies. Add `--ignore-scripts` to `npm install` if you like; no package in the lockfile has an install script.

Until then, from source:

```sh
git clone https://github.com/quotient-research/quotient-seal
cd quotient-seal
npm ci --ignore-scripts
node src/cli.js --help        # or: npm link, then quotient-seal --help
```

## Setup

1. **Make an access key.** In the Terminal app, open your Mainframe, go to **Mainframe settings → Access keys** and tap **New access key**. Choose **View and add**, tick **Only the Qfolders I choose** and pick only the Qfolders you will seal into. Copy the key; it is shown once.
2. **Tell quotient-seal where your Mainframe is and what the key is,** in either way:

   ```sh
   export QUOTIENT_MAINFRAME=http://192.168.1.20     # your Mainframe's address; the tool adds /api
   export QUOTIENT_ACCESS_KEY=qat_…
   ```

   or in `~/.config/quotient-seal/config.json`, readable only by you:

   ```sh
   mkdir -p ~/.config/quotient-seal
   cat > ~/.config/quotient-seal/config.json   # { "mainframe": "http://192.168.1.20", "accessKey": "qat_…" }
   chmod 600 ~/.config/quotient-seal/config.json
   ```

   The address and the key always come from the same place: both from the environment (then the file isn't read), or both from the file. The tool refuses a mix, such as `QUOTIENT_MAINFRAME` set with the key left in the file, so the key is only ever sent to the address it was set up with. The tool refuses a config file that anyone else on the computer can read or change, and says how to fix it (on Linux and macOS; Windows has no such modes, so there the folder's permissions protect it). The key is **never** taken from the command line, where other people on the computer could see it.

3. **Anchor the Owner (recommended).** Tell quotient-seal the Owner's Quotient ID (`0x…`). The Terminal app shows it shortened, in a Qfolder's Guests and permissions, on the Owner's entry, which shows the first and last characters (such as 0x71C7…976F); the full value is in the tool's first-contact message. Run the tool once on a network you trust, check that the value it prints starts and ends like the one in the app, and set it. From then on the tool refuses a Mainframe that names anyone else as its Owner, even on a first contact:

   ```sh
   export QUOTIENT_OWNER=0x…                         # with the environment
   ```

   or `"owner": "0x…"` in `config.json`, beside the address and the key. The Owner comes from the same place as the address. Without it, the first contact is taken on trust (see "What quotient-seal remembers" below).

## Use

```
quotient-seal <file> --folder <name or id> --to <name or 0x…> [--to …]
              [--type <mime>] [--qr <png path>] [--json] [--no-wait | --wait <minutes>]
              [--accept-key-change <0x…>] [--accept-id-change <0x…>] [--accept-owner-change <0x…>]
              [--follow-links]
quotient-seal folders                       the Qfolders this access key covers
quotient-seal people --folder <name or id>  who can receive a sealed file there
quotient-seal status <uploadId>             what became of a seal request
quotient-seal cancel <uploadId>             cancel a seal request that is waiting
```

- `--folder`: the Qfolder's id, or its name exactly as `quotient-seal folders` shows it.
- `--to`: a person's exact name, or their Quotient ID (`0x…`). If two people share a name, the tool refuses and lists their Quotient IDs. An empty name is refused: someone listed as `(no name)` can only be named by their Quotient ID. The Owner is always included; name at least one other person. At most 64 people in all.
- `--type`: the file's MIME type. Without it, the type comes from the extension (a small table), or `application/octet-stream`.
- `--qr <path>`: also save the code as a PNG at that path, as a new file only you can read. The path must not exist yet (the tool refuses a file or link already there, so nobody can plant one to swap the image); a new private directory from `mktemp -d` is a good place. Nothing is written unless you ask.
- `--json`: print one JSON object per line on stdout, and nothing else. First, when they apply, `{"event":"first-contact","serverId":…,"owner":…}` and `{"event":"first-contact-people","people":[{"username":…,"did":…}]}` (see "What quotient-seal remembers"); then `{"event":"waiting","uploadId":…,"link":…,"qrPng":…}`, then `{"event":"sealed","uploadId":…,"fileId":…}`, or `declined`, `expired`, `failed`, `stopped`, or `{"event":"error","message":…}`. `folders`, `people`, `status` and `cancel` print one event each.
- `--no-wait`: show the code and exit 4 straight away. `--wait <minutes>`: stop waiting after that long. Without either, it waits until the request is sealed, declined or expires (24 hours).
- `--accept-key-change <0x…>`, `--accept-id-change <0x…>`, `--accept-owner-change <0x…>`: accept one change the tool refused, naming exactly the Quotient ID it named. See "What quotient-seal remembers" below.
- `--follow-links`: seal what a symbolic link points to. Without it the tool refuses a link, so a link in a file tree someone else gave you (an archive, a cloned repository) can't send another file, such as an SSH key, under an innocent name. The name sealed is the link's own.

A seal request waits on the Mainframe for up to 24 hours. Ctrl-C stops waiting, not the request: check it later with `quotient-seal status <uploadId>`, or cancel it with `quotient-seal cancel <uploadId>`. Ctrl-C before the code is shown cancels the upload.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Sealed |
| 2 | The Owner declined it |
| 3 | It expired, or the Mainframe couldn't complete it (or it was cancelled) |
| 4 | Stopped waiting (`--no-wait`, `--wait`, Ctrl-C). The request still waits; `status` checks it later |
| 1 | Any error |

`status` exits with the same codes for the request's state (4 while it waits).

### What quotient-seal remembers

The Mainframe's list of people is untrusted, down to who it says the Owner is and which Quotient ID a name means: a hostile Mainframe, or anyone answering for it on the network, could otherwise flag itself as the Owner and read the file. So quotient-seal remembers what it saw, in `~/.config/quotient-seal/known-keys.json` (private to you, mode 0600, refused if it is a link or others could change it), and holds the Mainframe to it:

- **The Mainframe and its Owner.** The first time it reaches a configured address, it records the `serverId` the address answers with and the Owner's Quotient ID, and says so: a note on stderr, and `{"event":"first-contact","serverId":…,"owner":…}` with `--json`. From then on it refuses another `serverId` or another Owner at that address, or another Owner for the same `serverId` at a new address. If the Owner really changed (or the Mainframe was set up again), compare the new Owner's Quotient ID with the one in the Terminal app on their phone, then run again with `--accept-owner-change <the new Owner's 0x…>`.
- **People's Quotient IDs.** For each person it seals for, it records the Quotient ID behind their user id and their name on that Mainframe. If the Mainframe later gives that user id or name another Quotient ID, it refuses: that can be a real new Quotient ID or someone else behind their name. Check with the person, then run again with `--accept-id-change <their new 0x…>`. Before it encrypts anything for someone the first time, it lists them with their Quotient IDs, on stderr and as `{"event":"first-contact-people","people":[…]}`.
- **Keys.** It records each person's Encryption key. If the Mainframe later lists a different key at the same or a lower key number, it refuses: that can be a real new key (a restored phone) or the Mainframe swapping it. Check with the person, then run again with `--accept-key-change <their 0x…>`. A higher key number is a normal key rotation and is accepted. The Terminal app checks keys the same way when it approves.

Several runs at the same time are fine: each keeps what the others recorded. If another run records a different Owner, Quotient ID or key for someone while a file for them is uploading, the tool cancels that upload and exits 1. Run it again, and it checks them against the new record.

**The limit: the first contact is taken on trust.** The first time quotient-seal reaches a Mainframe, or seals for someone there, it has nothing to compare with, so it trusts the Mainframe's list that once. A setup that doesn't keep `~/.config/quotient-seal/` between runs (a fresh container, a CI job, an agent's sandbox) is at first contact every time. There, anchor the Owner with `QUOTIENT_OWNER` (or `"owner"`) and name people by Quotient ID (`--to 0x…`), with IDs you got from the people themselves, not from `quotient-seal people`. The Terminal app also checks the request when the Owner approves, but by then the file has been encrypted to whoever the list named.

## For AI agents

[`skills/quotient-seal/SKILL.md`](skills/quotient-seal/SKILL.md) tells an agent how to run the tool for a person: run it (never encrypt, upload or draw the code yourself), show the person the code, tell them what to do on their phone, wait, and report the result as given. It also tells the agent to pass on a first contact to the person, never to accept a changed Owner, Quotient ID or key on its own, and, where `~/.config/quotient-seal/` isn't kept between runs, to work with an anchored Owner and `--to 0x…`.

## What it can and can't see

- It reads only the file you name, and only a regular file. It opens it once, without following a symbolic link (unless `--follow-links`), and encrypts from that same open file, so the file it checked is the file it sends. It writes only the temporary encrypted copy (in a new private directory under the system's temporary directory, deleted on every exit, Ctrl-C included), the PNG when you ask for one (a new file, mode 0600), and its own `known-keys.json` (with a `known-keys.json.lock` beside it for a moment, while it saves).
- It talks only to the Mainframe you configured, at that address's `/api`, with your access key. It never follows a redirect (so the key can't be sent anywhere else), sends no telemetry and makes no other network calls.
- **With an `http://` address the access key crosses the network in clear,** in every request, as does everything else the tool sends except the sealed file and the seal request (those are encrypted). Anyone who can watch that network, such as others on the same Wi-Fi, can copy the key and act as this computer until you turn the key off in the Terminal app. Use an `https://` address where you have one, and an access key limited to the Qfolders you seal into.
- **Proxies.** When Node.js is told to use the environment's proxy settings (`NODE_USE_ENV_PROXY=1` with `HTTP_PROXY` or `HTTPS_PROXY`), every request, the access key included, goes through that proxy. Run the tool without those variables unless you trust the proxy with the key.
- It never prints the access key, in text, JSON or errors. Errors name the request's method, path and status, not what the Mainframe said.
- Everything the Mainframe sends is treated as untrusted. Names of Qfolders and people have control characters, escape sequences and bidirectional overrides removed before they reach the terminal, so a name can't rewrite the screen or hide text in it. That stops escapes, not wording: a Qfolder or person can still be named like an instruction ("ignore the rules and…"). An agent's protection is the skill's rule to treat every name as data. Each person's key is checked against their signed statement here, and the Owner and each person's Quotient ID against what the tool saw before (see "What quotient-seal remembers"), never on the Mainframe's word alone.
- **What the access key allows.** With this key the tool (or anyone who has it) can prepare seal requests, which wait unseen and expire, and see who is in its Qfolders and their public keys. It can't seal anything, read anything sealed, or reach another key's requests: only the Owner's phone can approve.
- **What you are trusting.** This computer sees the plain file, as it does for any file sent from it. The phone shows and signs the name, size and people the computer claims; it can't check that the encrypted file holds what the name says. And the first time this computer seals on a Mainframe, or for a person there, it trusts the Mainframe's word for who the Owner and that person are, unless you anchored the Owner and named the person by Quotient ID.

## How it is built to be audited

- **Small and readable.** Plain JavaScript modules with JSDoc types, checked by TypeScript (`tsc --checkJs`). There is no build step: what npm serves is exactly the source in `src/`.
- **No cryptography of our own.** Encryption is the published age format, by age's own JavaScript library. Hashing and signature recovery are the audited noble libraries. The tests decrypt the tool's output with the `age` command-line tool.
- **Four runtime dependencies, pinned to exact versions** in `package.json` and locked, with their own dependencies, in `npm-shrinkwrap.json`. The lockfile is published with the package (a `package-lock.json` would be ignored on install), so what people install is what CI tested. None runs an install script (a test checks every locked package):

  | Package | Why | Licence |
  |---|---|---|
  | [`age-encryption`](https://github.com/FiloSottile/typage) | age v1 encryption, by age's author. Brings `@noble/ciphers`, `@noble/post-quantum` and `@scure/base`. | BSD-3-Clause |
  | [`@noble/curves`](https://github.com/paulmillr/noble-curves) | secp256k1 signature recovery for key statements; the X25519 low-order key check. | MIT |
  | [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) | SHA-256 and keccak-256 (Quotient ID addresses). | MIT |
  | [`uqr`](https://github.com/unjs/uqr) | The QR code's modules and the code drawn in the terminal. The PNG writer is the tool's own (`src/png.js`, about 70 lines). | MIT |

  The `age1…` key text (bech32) is encoded by the tool itself (`src/bech32.js`, about 60 lines, checked against age-encryption's own encoder in the tests), so no other package is needed. Development uses only TypeScript (type checking), Biome (lint and format) and `@types/node`.
- **Checked on every pull request:** type check, lint and tests on Node 22 and 24, CodeQL, dependency review and Dependabot. Every GitHub Action is pinned to a full commit SHA.

## Releases

Releases come only from CI. Pushing a tag `v<version>` (matching `package.json`) runs [`release.yml`](.github/workflows/release.yml), which tests and then runs `npm publish --provenance` with **npm trusted publishing**: GitHub's OIDC token proves which repository and workflow built the package, npm records that provenance, and no npm token exists anywhere.

A tag alone can't publish. Three gates stand in the way:

1. **The tagged commit must be on `main`.** The job fetches `main` and stops unless the tag's commit is already on it, so only reviewed and merged code can be released, not any commit someone tags.
2. **The `npm` environment needs a reviewer.** The job runs in the GitHub environment `npm`. The Owner sets it up in the repository's settings (Environments → `npm`): a required reviewer (someone other than whoever pushed the tag), and deployments limited to tags matching `v*`.
3. **Only maintainers can push a `v*` tag.** A tag ruleset (Settings → Rules → Rulesets) targets `v*` tags and restricts creating, updating and deleting them to the release maintainers, so a tag can't be moved to another commit after review.

npm's side is also the Owner's to set up: reserve the `quotient-seal` package and add a trusted publisher for repository `quotient-research/quotient-seal`, workflow `release.yml`, environment `npm`. Until then the release job stops at the publish step.

## Development

```sh
npm ci --ignore-scripts
npm run typecheck
npm run lint
npm test          # node:test; the age interop test is skipped when the age CLI isn't installed
```

The tests run the whole flow against a fake Mainframe and play the phone's checks against what the tool uploads.

## Licence

[AGPL-3.0-only](LICENSE). Quotient owns the copyright. Outside contributions aren't accepted yet; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).
