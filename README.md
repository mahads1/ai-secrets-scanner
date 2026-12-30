# AI Secrets Scanner

A small, dependency-free Python tool that scans **prompt logs, AI traces, config
files, and plain text** for leaked API keys and secrets — the kind that end up
pasted into AI prompts, support tickets, SQL queries, and observability
platforms, and then get logged.

Born from a real incident pattern: in December 2026, PostHog disclosed that an
attacker chained a bug in its MCP server and walked out with **329 third-party
AI provider keys** that customers had pasted into prompts, traces, and queries
the platform had logged. Nobody stored those keys there on purpose. They leaked
there by workflow.

## What it detects

- OpenAI and Anthropic API keys
- AWS access key IDs
- GitHub tokens (classic + fine-grained)
- Slack tokens, Google API keys
- Azure connection strings / shared access signatures
- Private key blocks, JWTs, Bearer tokens
- High-entropy values in `key = value` assignments (entropy-scored)

Findings are **always redacted** in output — the scanner never prints a full
secret. Placeholder values (`your-api-key-here`, examples, dummies) are ignored.

## Usage

```bash
# scan a file or a whole directory
python3 scan_secrets.py examples/sample_prompt_log.txt
python3 scan_secrets.py ./logs/

# pipe anything through it
cat app.log | python3 scan_secrets.py -

# JSON output for pipelines
python3 scan_secrets.py ./logs/ --json

# exit code 1 when something is found — use it as a CI gate
python3 scan_secrets.py ./prompts/ || echo "secrets found, failing the build"
```

## Demo

Against the included sample log (all fake keys), the scanner finds 6 leaks and
ignores the placeholder and the clean lines:

```
examples/sample_prompt_log.txt:5  [OpenAI API key]  confidence 95  sk-p…REDACTED…MN
examples/sample_prompt_log.txt:6  [AWS access key ID]  confidence 95  AKIA…REDACTED…45
examples/sample_prompt_log.txt:7  [Bearer token]  confidence 70  Bear…REDACTED…CD
examples/sample_prompt_log.txt:8  [GitHub token]  confidence 95  ghp_…REDACTED…wx
examples/sample_prompt_log.txt:9  [High-entropy assigned secret]  confidence 75  X9f2…REDACTED…Ga
examples/sample_prompt_log.txt:11  [Private key block]  confidence 98  ----…REDACTED…--
```

## The practical playbook (tool or no tool)

1. **Treat every AI tool like it's logging you** — because somewhere, it is.
2. **Scan prompts and traces the way you scan code.** Secrets scanners were
   built for repos; AI logs are the new repo.
3. **If a key lands in a log, rotate it.** Deleting the line doesn't un-log it.
4. **Give AI tools scoped, short-lived keys** — never root or long-lived ones.

## Limitations

Regex + entropy heuristics, not magic: it will miss novel key formats and can
flag look-alikes. It's a tripwire, not a guarantee. Pair it with a real secrets
manager and short-lived credentials.

## License

MIT
