![](https://github.com/tyrchen/rust-lib-template/workflows/build/badge.svg)

# {{ project-name }}

description of the crate

## How to use it

```bash
$ cargo generate --git https://github.com/tyrchen/rust-lib-template
```

## Agent support

Generated projects include agent-facing guidance for both Codex and Claude:

- `AGENTS.md` for Codex project instructions.
- `.agents/skills/{spec,research,impl}` for Codex skills.
- `CLAUDE.md` and `.claude/skills/{spec,research,impl}` for Claude Code compatibility.
- `.claude/settings.json` turns off Claude Code's `Co-Authored-By` commit / PR attribution, and a
  `commit-msg` pre-commit hook rejects AI attribution trailers so history stays human-authored.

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

This project is distributed under the terms of MIT.

See [LICENSE](LICENSE.md) for details.

Copyright 2025 Tyr Chen
