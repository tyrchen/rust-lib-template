![](https://github.com/tyrchen/rust-lib-template/workflows/build/badge.svg)

# {{ project-name }}

description of the crate

## How to use it

```bash
$ cargo generate --git https://github.com/tyrchen/rust-lib-template
```

## Agent support

Generated projects include agent-facing guidance for Codex / AI agents:

- `AGENTS.md` for Codex project instructions.
- `.agents/skills/{spec,research,impl}` for Codex skills.
- A `commit-msg` pre-commit hook rejects `Co-Authored-By` and AI attribution trailers so history stays human-authored.

## Common tasks

```bash
make fmt      # cargo +nightly fmt
make lint     # fmt check + clippy -D warnings
make test     # nextest + doc tests
make audit    # cargo audit + cargo deny check
make ci       # lint + test + audit
```

Have fun with this crate!

## License

This project is licensed under MIT + NO CLAUDE (`MITNC-1.0`).

See [LICENSE](LICENSE) for details.

Copyright 2025 Tyr Chen
