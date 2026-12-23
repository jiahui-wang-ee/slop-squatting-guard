# Contributing to Slop-Squatting Guard

Thank you for your interest in contributing!

## Development Setup

```bash
git clone https://github.com/<your-username>/slop-squatting-guard.git
cd slop-squatting-guard
pip install -e .
python -m unittest discover -s tests -v
```

## Guidelines

- Keep runtime dependencies at **zero** (Python standard library only) so `slopguard` remains easy to audit and drop into any CI runner.
- Add unit tests in `tests/` for any new parser, ecosystem client, or scoring rule.
- Follow standard PEP 8 style and include type annotations.
