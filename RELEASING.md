# Releasing

Releases are published to PyPI by GitHub Actions through Trusted Publishing (OIDC).
No long-lived API token exists anywhere in the repository or in GitHub secrets.

## One-time setup (PyPI side, outside the repository)

1. Sign in to PyPI and open **Publishing** for the `ibkr-audit` project (or *Pending
   publisher* if the project has never been uploaded).
2. Register a GitHub publisher with **exactly** these values:

   | Field | Value |
   |---|---|
   | Owner | `reconkit` |
   | Repository | `ibkr-audit` |
   | Workflow name | `publish.yml` |
   | Environment | `pypi` |

3. In the GitHub repository settings, create an environment named `pypi`. Adding
   required reviewers there turns every release into a manual approval gate.

Any mismatch in the table above makes the upload fail with HTTP 403. The project name
is only reserved once the first upload succeeds — before that, `ibkr-audit` is free for
anyone to take on PyPI.

## Release checklist

1. **Bump the version in both places.** `pyproject.toml` and
   `src/ibkr_audit/__init__.py`. `tests/test_packaging.py` fails if they drift apart.
2. **Bump `rules_version`** in `src/ibkr_audit/rules/server_versions.yaml` when rule
   content or severities changed, so reports stay attributable.
3. **Update the frozen schema only for real contract changes.** Additive optional
   fields are a minor change; renaming or removing fields requires a new
   `report-vN.schema.json`.
4. **Run the gates locally**: `uv run pytest -q`, `uv run ruff check src tests scripts`,
   `uv run mypy src`.
5. **Commit, then tag**: `git tag -a v0.1.0 -m "v0.1.0"` and push the tag. The tag must
   be `v` plus the exact `pyproject.toml` version, otherwise `publish.yml` fails before
   building anything.
6. **Watch the `Publish to PyPI` workflow.** It runs the full test suite, re-runs the
   `ib_async` constant cross-check with the `[live]` extra, builds both artifacts, and
   verifies the wheel is `py3-none-any` before uploading.
7. **Verify the published artifact**:
   `uvx ibkr-audit@0.1.0 --help` and `uvx --from "ibkr-audit[live]" ibkr-audit probe --help`.

## If a release is broken

PyPI does not allow re-uploading a version number, not even after deleting the release.
Use **Yank** on the PyPI release page so new installs skip it, then publish a fixed
patch version. Never reuse the yanked number.
