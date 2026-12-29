# Contributing to `echo-dag`

Thank you for your interest in contributing to `echo-dag`!

## Development Setup

`echo-dag` requires Python 3.10+ and uses only the Python standard library.

```bash
git clone https://github.com/meltoniallc/echo-dag.git
cd echo-dag
python3 -m pip install -e .
```

You can also run directly from the source tree without installing:

```bash
PYTHONPATH=src python3 -m echo_dag.dag --help
```

## Running Tests & Checks

Run the full stdlib test suite, bytecode compilation check, and linter before opening a pull request:

```bash
python3 -B -m compileall -q src tests
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
ruff check src tests
```

## Zero-Dependency Policy

`echo-dag` strictly maintains **zero runtime dependencies** (`dependencies = []` in `pyproject.toml`). All runtime code under `src/echo_dag/` and tests under `tests/` must rely solely on the Python 3.10+ standard library and run cleanly across Linux, macOS, and Windows.

## Security & Design Invariants

Changes must preserve `echo-dag`'s fail-closed guarantees:

- Strict Merkle DAG acyclicity and `L0` → `L1` → `L2` → `L3` layer monotonicity.
- Unicode-normalized static quarantine vetting without printing or persisting matched secret values.
- Lossless atomic invariant recall (`R_inv = 1.0`), pairwise Jaccard poser rejection, typed morphism seams, and capability non-interference (`Cap(Skill) ∩ Cap_Acquire = ∅`).
- Safe filesystem handling (no symlinks/hardlinks, no state written inside Git repositories).

## Pull Request Checklist

- [ ] All unit tests pass (`PYTHONPATH=src python3 -B -m unittest discover -s tests -v`).
- [ ] `ruff check src tests` reports zero errors.
- [ ] Zero third-party runtime dependencies added.
- [ ] New behavior or bug fixes include targeted regression tests in `tests/`.
- [ ] Relevant documentation (`README.md`, `docs/architecture.md`, `CHANGELOG.md`) is updated when user-facing behavior changes.
- [ ] No secrets, tokens, or machine-specific local paths are included.
