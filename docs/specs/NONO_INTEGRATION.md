# Spec: envi as a nono credential source

**Status:** Draft. Design only; nothing described here is implemented in `envi`.
**Date:** 2026-12-24
**Versions used for validation:** `envi` 0.1.12, nono 0.84.0, nono profile `nolabs-ai/opencode` 0.4.2
**Related:** [`../reports/AGENT_KEY_CACHE_REPORT.md`](../reports/AGENT_KEY_CACHE_REPORT.md). Fix 1 in that report (moving the agent's endpoint out of the vault cache) is a prerequisite for the trust boundary in section 6.

## 1. Goal

Let a sandboxed agent such as OpenCode *use* a secret from an envi vault without the secret or the vault's private key ever entering the sandbox.

This should keep the property the README describes for terminals: credentials are unlocked in one terminal session and cannot be reused from outside it.

The reason to do this with envi instead of nono's built-in routes is that a vault is shared by a team. Rotating a secret in the vault reaches every member's sandboxed sessions without provisioning each machine's system keystore.

## 2. Design in one paragraph

Do not run `envi` inside the sandbox and do not export its secrets into the sandbox's environment. Instead, make `envi` a host-side credential source for nono's proxy. nono calls `envi` when it needs a secret, `envi` prints the value, and the proxy adds it to outgoing requests. The sandboxed process only ever sees a placeholder token.

## 3. How a request flows

```
your terminal (trusted)                       sandbox (opencode / AI agent)
---------------------------                   -------------------------------
envi agent holds the vault key               ANTHROPIC_API_KEY=nono_<phantom>
      ^                                            |
      | key lookup                                 | POST api.anthropic.com/v1/messages
envi credential get ANTHROPIC_API_KEY              | x-api-key: nono_<phantom>
      ^                                            v
      | started by nono on first use         nono proxy (on the host)
nono proxy ----------------------------------------+
                                                   1. checks the phantom and endpoint_rules
                                                   2. replaces the phantom with the real key
                                                   3. caches the key for cache_ttl_secs
```

1. You unlock the vault in your terminal, as today, with `envi` or `envi exec`. The agent caches the private key for that terminal session.
2. You start the sandbox: `nono run --profile opencode-envi -- opencode --standalone`. nono places a phantom token in the `ANTHROPIC_API_KEY` variable of the sandboxed process.
3. OpenCode sends its request with the phantom token. The request goes through the nono proxy.
4. The proxy checks the phantom token and the endpoint rules. The first time it needs the real key, it runs `envi credential get` on the host, outside the sandbox.
5. `envi` reads the vault from its local cache, gets the key from the agent, decrypts that one secret and prints it.
6. The proxy puts the real key in the request, forwards it and keeps a copy for `cache_ttl_secs`.

## 4. Unlock semantics

nono never unlocks the vault. It only asks `envi` for one secret, and `envi` returns it only if the vault is already unlocked in the terminal session.

- **Unlocking:** there is no separate login step. Entering the passphrase in `envi` or `envi exec` in a terminal caches the key for that terminal session.
- **Not unlocked:** the capture exits with "locked", the proxy has no key to inject, and the sandboxed agent's request fails. The remedy is to unlock in the terminal.
- **Same terminal:** the unlock must happen in the terminal session that ran `nono run`, because keys are scoped per terminal session.
- **Prompting:** the capture must never prompt for a passphrase. A prompt would appear without warning, triggered by something the sandboxed agent did, and the user would have no way to tell whether it is genuine. The profile must therefore not set `interaction.stdio` or `interaction.stdin` on the capture.
- **Duration:** the agent forgets the key after 30 minutes without a request, and every request to the agent restarts that clock. Each capture makes such a request, so a session in active use keeps the vault unlocked for as long as it is used. Fix 4 in the agent report (a maximum lifetime that activity does not extend) puts an upper bound on this.

## 5. The nono profile

nono's extension point for an external credential source is a `cmd://` credential key on a custom route, backed by a `credential_capture` entry. The guide shipped with nono states that captures run on the host when the proxy first needs the credential and that the captured value is never exposed to the sandboxed process.

The following profile was accepted by `nono profile validate` on nono 0.84.0. It has not been run.

```json
{
  "extends": "nolabs-ai/opencode",
  "meta": {
    "name": "opencode-envi",
    "version": "0.1.0",
    "description": "OpenCode with secrets from an envi vault, injected by the nono proxy"
  },
  "filesystem": {
    "deny": ["$HOME/Library/Caches/envi"]
  },
  "network": {
    "credentials": ["envi_anthropic"],
    "custom_credentials": {
      "envi_anthropic": {
        "upstream": "https://api.anthropic.com",
        "credential_key": "cmd://envi_anthropic",
        "env_var": "ANTHROPIC_API_KEY",
        "inject_header": "x-api-key",
        "credential_format": "{}",
        "endpoint_rules": [{ "method": "POST", "path": "/v1/messages**" }]
      }
    }
  },
  "credential_capture": {
    "envi_anthropic": {
      "command": [
        "/usr/local/bin/envi",
        "credential",
        "get",
        "--vault",
        "platform",
        "--name",
        "ANTHROPIC_API_KEY"
      ],
      "stdin": "request_json",
      "timeout_secs": 10,
      "cache_ttl_secs": 900
    }
  }
}
```

Notes on the profile:

- **Base profile:** package profiles are addressed by their namespace. `extends: "opencode"` fails with "base profile 'opencode' not found"; use `nolabs-ai/opencode`.
- **`filesystem.deny`:** this covers the fact that the base profile grants read-write access to `~/Library/Caches`, where envi keeps its vault cache and its agent's discovery file. On Linux, nono's schema states that a deny covers only paths that exist when the sandbox starts. The equivalent deny there would be `$HOME/.cache/envi`.
- **`endpoint_rules`:** when the list is not empty, only requests that match a rule are forwarded. This is what limits the sandboxed agent to *using* the key on those paths.
- **`stdin: "request_json"`:** nono writes a JSON object to the capture's standard input with `session_id`, `credential_name`, `route_id`, `request_host`, `request_path`, `request_method` and `cache_scope`. `envi` can record these for audit.
- **Capture environment:** nono sets `NONO_SESSION_ID`, `NONO_REQUEST_HOST`, `NONO_REQUEST_PATH`, `NONO_REQUEST_METHOD`, `NONO_CACHE_SCOPE`, `NONO_CAPTURE_CREDENTIAL` and `NONO_CAPTURE_ROUTE`, and removes its proxy variables. A remote vault fetch made by the capture therefore does not go through the nono proxy.
- **`timeout_secs`:** the default is 5 seconds. The value is set to 10 to leave room for a remote vault fetch, which `envi` bounds at 5 seconds (`lib/src/vault_repo.rs:13`).
- **`cache_ttl_secs`:** the default is 900 seconds. After a secret is rotated in the vault, a running session picks up the new value within this time.
- **`env_var`:** enable either this route or the base profile's built-in `anthropic` route, not both, because they set the same variable.
- **Executable path:** nono's schema states that the capture executable is resolved before the proxy starts, so a missing `envi` binary fails when the sandbox starts.

## 6. Trust boundary

| | Host (trusted) | Sandbox |
|---|---|---|
| Passphrase | entered in the terminal | never |
| Vault private key | agent process | never |
| Secret value | capture process (briefly), proxy memory (`cache_ttl_secs`) | never; placeholder only |
| Use of the secret | | only on the route's upstream, within `endpoint_rules` |

What the sandboxed agent can still do is *use* the key within the endpoint rules, for example spend money on model calls. It cannot read the key or send it to another host.

Rules that keep this boundary intact:

1. **Never grant the sandbox access to envi's state.** That means the config directory (it holds the storage credentials), the vault cache and the agent's endpoint directory. Add a `filesystem.deny` entry for the cache as a second layer.
2. **Never run `envi` inside the sandbox.** `nono run -- envi exec -- <command>` needs the agent's key, which hands the vault key to the sandboxed process.
3. **Do not wrap nono in `envi exec`.** `envi exec -- nono run -- <command>` puts real secrets into the environment that nono passes to the sandbox. The `opencode` profile sets no `environment.allow_vars`, and nono's guide states that all host variables are passed through when it is absent.
4. **Keep the capture non-interactive** (section 4).

## 7. Changes in `envi`

1. **`envi credential get --vault <name> --name <SECRET_NAME>`**
   - A hidden subcommand, like `agent --serve`, meant for nono's `credential_capture`.
   - Never prompts and needs no terminal.
   - Prints the secret value to standard output and nothing else. Diagnostics go to standard error.
   - Proposed exit codes: `0` success, `2` locked (no cached key for this terminal session), `3` vault or secret not found, `1` any other error.
   - Reads the request JSON from standard input when nono provides it, for audit.
2. **Cache-first reads.** `VaultRepo::pull()` merges the local and remote documents on every call, with a 5-second timeout on the remote (`lib/src/vault_repo.rs:80-87`). The capture should serve the secret from the local cache and treat a remote refresh as optional, so that it normally finishes in milliseconds.
3. **Decrypt only the requested secret.** `list_secrets` currently decrypts every secret (`lib/src/secrets.rs:93-100`). The capture should decrypt one value. This is Fix 3 in the agent report.
4. **Optional: a profile generator.** A command that writes the nono profile from a list of routes, so that the `custom_credentials` and `credential_capture` blocks are not written by hand. The output would go to nono's profile drafts directory, where `nono profile promote` shows a diff before anything is applied. Where the route declarations live (the `.envi` file, which is currently limited to `tag` and `vault` lines, or a separate file) is an open design choice.

## 8. Secrets that do not fit this model

The proxy can only inject a secret into an HTTP request to one upstream host. The following do not fit:

- Secrets used over other protocols, such as database URLs or SSH keys.
- Keys that a client library uses across many hosts.
- Requests that the client signs locally.

nono 0.84.0 has no first-class way to place a value from a `cmd://` capture into an environment variable: its `env_credentials` field accepts system keystore accounts and `op://`, `bw://`, `apple-password://` and `env://` references only. The recommended default is to keep such secrets out of sandboxed sessions. For AWS, nono offers a route type (`aws_auth`) where the proxy signs requests itself; that has not been evaluated for use with `envi`.

## 9. Open questions

These could not be answered from inside a sandbox. Each needs a short test on the host.

1. **Session identity of the capture process.** `envi` scopes keys by terminal session, and nono starts the capture. The capture finds the cached key only if it belongs to the same session as the terminal that ran `nono run`. To test, make the capture a script that records its session ID, parent process, working directory and environment variable names to a file. Repeat with `--detached`. If the session is not inherited, the design needs an explicit grant from the terminal session to the nono session.
2. **Trailing newline.** Confirm that nono trims the output of a `text` capture, so that `envi` does not inject a key ending in a newline.
3. **TLS trust.** The proxy has to intercept TLS to replace the placeholder. Confirm that the sandboxed client trusts the proxy's certificate authority on a custom route.
4. **Failure behavior.** Observe what error the sandboxed client receives when the capture exits with "locked".
5. **Environment and working directory.** Check which of them the capture inherits. The `.envi` defaults depend on the working directory.
6. **Loopback restrictions.** Confirm that the sandboxed process cannot reach the agent's socket once the nono proxy is active. This was checked only in a sandbox with no network filtering.
7. **Linux.** Everything here was checked on macOS only.

## 10. Possible extensions

- Per-secret routing metadata in the vault, so that a route's upstream, header and endpoint rules are data rather than profile text.
- `cache_ttl_secs: 0`, so that every request triggers a capture and can be recorded by `envi`. This costs one capture per request.
- The agent as a broker (Fix 5 in the agent report), so that the capture asks the agent for one secret and no process outside the agent holds the private key.
