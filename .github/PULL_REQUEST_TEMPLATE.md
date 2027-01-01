## Summary

Describe what changed and why.

## Related Issue

Closes #

## Type of Change

- [ ] Bug fix (non-breaking)
- [ ] New feature (non-breaking)
- [ ] Security hardening / fix
- [ ] Documentation / CI / maintenance
- [ ] Breaking change

## Verification

List the commands run and their results:

- [ ] `python -m py_compile *.py`
- [ ] `python -m pytest -v tests/test_fim.py tests/test_geoip_performance.py tests/test_notifier.py`
- [ ] `python -m pytest -v tests/test_gui_alerts.py`
- [ ] `python -m pytest -v tests/test_gui_scheduler.py`
- [ ] `python -m pytest -v tests/test_polling_and_dialog_guards.py`

## Security & Hygiene Checklist

- [ ] No secrets, tokens, `.env`, `config.json`, `alert_config.json`, `*.pwd`, or personal IPs/phone numbers committed.
- [ ] Any credentials/tokens are passed via environment variables, headers, or SSH `stdin` (never CLI args or URLs).
- [ ] Tests added or updated for behavioral changes.
