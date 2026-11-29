# PR Chaos & Security Guardian

> **Fly.io Hacksgiving 2026 Entry** — A zero-credential Pull Request security &
> prompt-injection guardian running inside a **Fly.io Sprite** using the
> **GitHub Sprite Connector**.

## What It Does

AI code-review agents are increasingly targeted by prompt injection hidden
inside PR descriptions, markdown comments, and Trojan Source Unicode
characters. If an agent holds a raw `GITHUB_TOKEN` inside its sandbox, a single
successful hijack can merge malicious code or exfiltrate secrets.

**PR Chaos & Security Guardian** solves this by combining:

1. **Fly.io Sprite Sandbox**: Runs inside a hardware-isolated, persistent Linux
   microVM with scale-to-zero and persistent audit history on the Sprite
   filesystem.
2. **Zero-Credential GitHub Sprite Connector**: Never stores `GITHUB_TOKEN`
   inside the VM. All GitHub calls route through the Sprite Gateway under a
   **deny-by-default** policy (`configs/github-connector-policy.json`) that only
   allows reading PR diffs and posting comments—blocking merges and deletions.
3. **Multi-Layer Scanner**:
   - **Prompt Injection (`PI-001`, `PI-002`)**: Detects instruction overrides
     and hidden HTML directives aimed at AI reviewers.
   - **Unicode Obfuscation (`UNI-001`)**: Flags invisible/bidirectional control
     characters (Trojan Source).
   - **Secret Leaks (`SEC-001`..`SEC-004`)**: Catches GitHub, AWS,
     OpenAI/Slack tokens, and private keys, redacting them before reporting.
   - **Chaos Patterns (`CHAOS-001`, `CHAOS-002`)**: Flags `curl | bash`,
     `shell=True`, `chmod 777`, and destructive commands.

## Quickstart (Local)

```bash
uv sync
cp samples/.env.example .env
uv run pytest -v
uv run uvicorn pr_guardian.app:app --host 0.0.0.0 --port 8080
```

## Deploy on Fly.io Sprite

```bash
sprite login
sprite create pr-guardian
sprite use pr-guardian
sprite exec bash deploy/sprite_start.sh
```

## Project Structure

- `src/pr_guardian/` — Modular FastAPI app, scanner, Sprite client, and UI
- `configs/github-connector-policy.json` — Least-privilege connector policy
- `samples/.env.example` — Environment configuration template
- `tests/` — Unit and integration test suite (`pytest` + `ruff`)
- `docs/STANDARDS.md` — Development standards
