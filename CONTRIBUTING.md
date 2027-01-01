# Contributing to Rampart (Server Status Monitor & VPS Security Sentinel)

Thank you for contributing! Whether you are fixing a bug, adding detection coverage, improving docs, or tightening security checks, pull requests are welcome.

## Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/mbogdanov/server-status-monitor.git
   cd server-status-monitor
   ```
2. Install runtime and test dependencies:
   ```bash
   pip install -r requirements.txt
   pip install pytest
   ```
   *(For headless Linux testing without GUI/WebView2 packages, only `pytest requests psutil Pillow` plus system `python3-tk` are needed.)*
3. Copy example config files if running locally:
   ```bash
   cp config.example.json config.json
   cp .env.example .env
   ```

## Running Tests

Run the syntax check and test suite before opening a PR:

```bash
python -m py_compile *.py
python -m pytest -v tests/test_fim.py tests/test_geoip_performance.py tests/test_notifier.py
python -m pytest -v tests/test_gui_alerts.py
python -m pytest -v tests/test_gui_scheduler.py
python -m pytest -v tests/test_polling_and_dialog_guards.py
```

The GUI test files are invoked separately so their headless `gui` module stubs do not collide in `sys.modules`.

Note: `test_geoip_performance.py` asserts `signal.SIGKILL` behavior, which passes on Linux/macOS (and GitHub Actions CI) where `SIGKILL` exists.

## Code Style & Security Hygiene

- Keep changes focused and minimal; match surrounding Python conventions.
- Add or update unit tests for behavioral changes and security fixes.
- **Never commit secrets or real infrastructure data:** ensure `.env`, `config.json`, `alert_config.json`, `*.pwd`, personal IPs, phone numbers, or real hostnames are never staged.
- Never pass tokens or credentials via CLI arguments or URL query strings — use environment variables, HTTP headers, or SSH `stdin`.
- Use `hmac.compare_digest` for any secret/token comparisons.

## Submitting Pull Requests

1. Create a descriptive feature or fix branch from `main`.
2. Verify all relevant tests pass cleanly.
3. Fill out the PR template clearly, linking any related issue.
4. For security vulnerabilities, **do not** open a public issue or PR — follow [SECURITY.md](SECURITY.md) instead.

By participating in this project, you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).
