# Security

## Reporting a problem

Please report security problems privately, through GitHub's private vulnerability reporting: on this repository, open **Security → Report a vulnerability**. Don't open a public issue or pull request for one.

Say what you found, how to reproduce it, and what it lets someone do. We'll acknowledge the report, keep you informed, and credit you when the fix ships unless you'd rather not be named.

## In scope

- This tool's code in `src/`, its tests, and how it is built and released (`package.json`, the lockfile and `.github/workflows/`).
- Anything that would let the access key reach anyone but the configured Mainframe, or appear in output, logs or errors.
- Anything that would let a Mainframe, a network attacker or a file name put text on the terminal that isn't plain text (escape sequences, control characters, bidirectional overrides).
- Encrypting to a key the tool should have refused: a key statement that doesn't verify against the person's Quotient ID, a low-order key, or a changed key without `--accept-key-change`.
- A seal request or encrypted file that doesn't match what the tool claims, or that the Owner's phone would accept although it shouldn't.
- The temporary encrypted copy left on disk, or written where others can read it.
- Dependencies: a vulnerable or compromised package in the lockfile.

## Out of scope here

- The Mainframe and the Terminal app, which are separate products. Report problems in them to Quotient through the same channel; we'll route them.
- What ADR 0012 already accepts: the computer running the tool sees the plain file, and the phone signs the name and size the computer claims.
- Attacks that need control of the user's own computer account.
