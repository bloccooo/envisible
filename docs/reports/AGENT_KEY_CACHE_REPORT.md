# Report: The key agent's cached key is not bound to the caller

**Date:** 2026-12-24
**Codebase version:** 0.1.12
**Scope:** The key agent (`cli/src/agent.rs`) and the clients that use it (`envi exec`, the TUI): how the cached private key is protected, who can obtain it, and what a client receives.
**Status:** Review only, no code changes. This is a second opinion on the agent that extends [`SECURITY_REPORT.md`](./SECURITY_REPORT.md) (Findings 2, 5 and 11); it does not replace that audit.
**Method:** Code review by an OpenCode agent. `envi` itself was not exercised. The sandbox observations in section 5 were made live, from inside a nono sandbox on macOS.
**Related design:** [`../specs/NONO_INTEGRATION.md`](../specs/NONO_INTEGRATION.md) uses the agent from outside a sandbox and depends on Fix 1.

## Fix tracking

- [ ] **Fix 1 — Make the agent verify the caller** (high) — not implemented. Move the agent to a Unix domain socket in a private directory outside the vault cache, derive the terminal-session label from the socket's peer credentials, and remove the bearer token and the client-supplied session label. This supersedes the socket location proposed in `SECURITY_REPORT.md` Finding 2 (`cache_dir().join("agent.sock")`); see sections 3.1 and 5 for why.
- [ ] **Fix 2 — Zeroize and lock key memory** (high) — not implemented. Same item as "Key material not zeroized or mlock'd" in `SECURITY_TODO.md`.
- [ ] **Fix 3 — Decrypt only the secrets that will be injected** (medium) — not implemented. `envi exec` still decrypts every secret before filtering by tag.
- [ ] **Fix 4 — Track unlock lifetime per terminal session** (medium) — not implemented. One idle timer still covers every session, there is no maximum lifetime, and `envi logout` still stops the shared agent.
- [ ] **Fix 5 — Make the agent a broker that never returns the private key** (destination, large) — not started. The agent still answers `GetKey` with the private key.
- [ ] **Fix 6 — Refresh `SECURITY_TODO.md` for drift** (low) — two entries no longer match the code; see section 7.

---

## 1. Summary

Caching the private key in memory for 30 minutes is a reasonable trade, and never writing it to disk is the right call. The weakness is not that the key is cached.

The weakness is that nothing binds the cached key to the caller, and that the agent hands clients the master key instead of the secrets they asked for. The per-terminal scoping described in the README therefore holds only for clients that follow the rules. It does not hold against another process running as the same user.

Fixes 1 to 4 are small and can be done independently. Fix 5 is the structural fix and is much larger.

## 2. What is cached, and where

- **Cached value:** the member's X25519 private key seed, 32 bytes, kept in a `HashMap<(vault_id, session_id), [u8; 32]>` inside the agent process (`cli/src/agent.rs:325`). The Ed25519 signing key is derived from it (`lib/src/crypto.rs:178`) and the vault key is unwrapped with it (`lib/src/crypto.rs:90`). It is the root for both reading and signing, and it has no expiry of its own.
- **Session label:** the terminal session leader's PID plus its start time. The *client* computes it (`cli/src/agent.rs:25-38`) and sends it with each request (`cli/src/agent.rs:208`, `cli/src/agent.rs:221`).
- **Discovery file:** `agent.json`, holding the agent's address and bearer token, written with mode `0o600` to `cache_dir()` (`cli/src/agent.rs:48-77`). `cache_dir()` is `ProjectDirs::from("", "", "envi").cache_dir()` (`lib/src/vault_repo.rs:234-238`), which is `~/Library/Caches/envi` on macOS and `~/.cache/envi` on Linux.
- **Transport:** TCP on `127.0.0.1`, OS-assigned port (`cli/src/agent.rs:307`).
- **Lifetime:** the agent exits after 30 minutes with no request (`cli/src/agent.rs:40`, `cli/src/agent.rs:331-341`), when it receives `Kill` (`cli/src/agent.rs:427-436`), or drops one vault's keys on `ForgetVault`.
- **Process count:** one agent per user account. The first client that needs one spawns it (`cli/src/agent.rs:163-183`); every other terminal connects to the same process.

## 3. Findings

### 3.1 The agent never checks who is calling

`handle_connection` verifies only that the request's token equals the agent's token (`cli/src/agent.rs:387`). It then answers `GetKey` by looking up the `(vault_id, session_id)` pair that the client sent (`cli/src/agent.rs:398-408`). It never looks at the process on the other end of the connection.

The session label is computed by the client (`cli/src/agent.rs:25-38`), and the function that computes it ships in the same binary. A process running in the same terminal session as the legitimate client therefore computes the same label.

Consequence: the per-terminal scoping separates honest clients. It does not stop a process that can read `agent.json`, because that process has the token and can send any label it likes. This includes an AI agent launched from the same terminal as the one where the vault was unlocked.

### 3.2 Clients receive the master key

`GetKey` returns the private key as a hex string (`cli/src/agent.rs:405`). The client decodes it (`cli/src/agent.rs:213`) and uses it directly in `envi exec` (`cli/src/commands/exec.rs:154-167`) and in the TUI (`cli/src/commands/ui.rs:47-60`).

`Session` keeps the vault key, the signing key and the private key together (`lib/src/crypto.rs:409-416`). Every client that can read secrets can therefore also sign vault documents.

Consequence: a memory bug in any client exposes the key to the whole vault, not just to the secret the client was handling.

### 3.3 The key's memory and transport are unprotected

- The private key travels as hex text inside JSON over loopback TCP, in both directions (`cli/src/agent.rs:222`, `cli/src/agent.rs:405`). This is Finding 2 of `SECURITY_REPORT.md`.
- Along the way it exists as a `String`, a `Vec<u8>` and a plain `[u8; 32]`. Neither crate's manifest includes `zeroize`, `subtle` or `secrecy`.
- The agent token is compared with `!=` (`cli/src/agent.rs:387`).

These are restated here because Fix 1 changes the transport and makes part of this finding moot.

### 3.4 Every terminal shares one agent and one idle timer

The agent has a single `last_activity` value (`cli/src/agent.rs:327-328`). Every authenticated request resets it (`cli/src/agent.rs:394`), including the `Ping` that each client sends when it connects (`cli/src/agent.rs:155`, `cli/src/agent.rs:196-202`).

The watchdog exits the whole process once that shared value is older than 30 minutes (`cli/src/agent.rs:331-341`). A busy terminal therefore keeps every other terminal's cached key alive. There is no maximum lifetime.

### 3.5 `envi logout` stops the shared agent

`envi logout` sends `Kill` to the agent (`cli/src/main.rs:85`, `cli/src/agent.rs:246-257`), and the agent exits (`cli/src/agent.rs:433-436`). One agent holds the keys for every terminal session, so logging out in one terminal appears to clear the cached keys in all of them.

The README says the opposite: "logging out in one terminal only affects that terminal. Other open terminals retain their cached credentials" (`README.md:149`).

This finding comes from reading the code. It has not been tested with two terminals.

### 3.6 `envi exec` decrypts every secret before filtering

`exec` calls `list_secrets`, which decrypts every secret in the vault (`lib/src/secrets.rs:93-100`), and only then filters by tag (`cli/src/commands/exec.rs:169-170`). The plaintext of secrets outside the requested tag exists in the `exec` process although it is never used.

## 4. Recommendations, in order

1. **Make the agent verify the caller.** Listen on a Unix domain socket in a private directory (`0o700`) outside the vault cache. Read the caller's PID and UID from the socket, and let the agent compute the session label from that PID instead of accepting the client's value. The socket's permissions then provide access control, so the bearer token and the client-supplied label can be removed. Until this is done, session scoping is a convention rather than a control.

2. **Zeroize and lock key memory.** Zero out the private key, vault key and session when they are dropped, stop serializing the key as hex text, and prevent the agent from being written to core dumps or swap. This reduces what a memory disclosure can leak.

3. **Decrypt only what will be injected.** Decrypt each secret's name and tags first, then decrypt values only for secrets that match the filter. This limits what a bug in `exec` can expose to the secrets the command was meant to receive.

4. **Track unlock lifetime per terminal session.** Keep an idle timer per session, add a maximum lifetime that activity does not extend, and make `envi logout` (or a new `envi lock`) lock the current terminal only, with an option to lock everything.

5. **Make the agent a broker.** Keep the private key inside the agent and have clients ask for operations such as "decrypt these secrets for this vault", instead of receiving the key. A client can then expose only what it asked for, and the agent can enforce per-session and per-tag limits and can log what was read. This is what would make the roadmap item "Scoped secret injection" (`README.md:191`) enforceable. It is a large refactor because the TUI's write path signs documents with the same key, so move the read path (`envi exec`) first.

## 5. Related observation: the cache directory is reachable from a nono sandbox

Fix 1 moves the agent's socket out of the vault cache. The reason was observed during this review, from inside a nono 0.84.0 sandbox whose capability list matched the `nolabs-ai/opencode` profile:

- `~/Library/Caches/envi` could be listed from inside the sandbox. The nono profile groups `user_caches_macos` and `user_caches_linux` grant read-write access to `~/Library/Caches` and `~/.cache`, and that is where the vault cache and `agent.json` live.
- A TCP connection to an arbitrary loopback port succeeded from inside the sandbox.
- `~/Library/Application Support/envi`, where the config file lives, could not be read.

Together with Finding 3.1, this means that a sandboxed process may be able to read the agent's address and token and connect to the agent, provided the sandbox grants those cache directories.

Limits of this observation:

- No `agent.json` was present at the time, because no agent was running. No key was requested and no token was read.
- The sandbox used for the review had no network filtering active, so the loopback result may differ when the nono proxy is in use.
- Only macOS was checked.

## 6. What was verified and what was not

Verified by reading the code: every file and line reference in sections 2 and 3, the absence of `zeroize`, `subtle` and `secrecy` from both crate manifests, and the `logout` code path.

Observed live: the three sandbox results in section 5.

Not verified:

- That a process other than the legitimate client can actually retrieve a key from a running agent. This follows from the code but was not attempted.
- The `logout` behavior with two open terminals.
- Behavior on Linux.
- That the vault cache on Linux is `~/.cache/envi`. This is the default of the `directories` crate and was not checked on a Linux machine.

## 7. Drift in the existing audit

`SECURITY_REPORT.md` and `SECURITY_TODO.md` were written for version 0.0.39. Two entries no longer match the code:

- **Finding 5 (agent key persists for 8 hours):** the idle timeout is now 30 minutes (`cli/src/agent.rs:40`). The parts about the timer resetting on activity and the absence of a lock command still apply (sections 3.4 and 3.5).
- **Finding 10 and the "Low" TODO entry for `ttyname`:** `get_tty()` no longer exists. It has been replaced by `get_session_id()`, which uses `getsid` (`cli/src/agent.rs:25-38`).

Some line references in `SECURITY_TODO.md` have also moved: the agent token check is at `cli/src/agent.rs:387` and the in-memory key store at `cli/src/agent.rs:325`.

Finding 1 (storage credentials in invite tokens) is still present in the code (`lib/src/invite.rs:91`). Its priority is unchanged and it is outside the scope of this report.

## 8. Approaches considered and not recommended

- **Storing the key in the OS keychain to avoid the passphrase prompt.** This trades a short-lived copy in memory for a copy on disk that is readable whenever the user's login keychain is unlocked.
- **A shorter idle timeout as the main defense.** It does not change who can ask the agent for the key.
- **Returning the vault key instead of the private key to read-only clients.** The vault key still decrypts every secret, so this does not reduce exposure enough to justify a protocol change on its own.
