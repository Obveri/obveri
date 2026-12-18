# Website Operations

This runbook covers the static `obveri.com` artifact. It does not authorize repository publication, Cloudflare access, DNS mutation, custom-domain activation, package release, preview upload, or production deployment.

## Architecture

- **Immutable source:** one resolved Git commit object
- **Reviewed landing sources:** repository-root English `index.html` and localized Thai `website/th/index.html`
- **Other reviewed source paths:** the remaining explicit `website/` assets and two explicit `assets/brand/` files
- **Builder:** `scripts/build_website.py`
- **Output:** allowlisted `dist/site-<full-commit>` artifact
- **Completion evidence:** sibling `dist/.site-<full-commit>.complete` marker binding the commit and artifact manifest
- **Target:** Static Cloudflare Pages Direct Upload
- **Backend:** none
- **Telemetry, analytics, cookies, and form submission:** none

The release builder resolves the requested ref to one full commit ID with Git replacement objects disabled, verifies byte-for-byte that the executing `scripts/build_website.py` is the blob from that same commit, and reads every deployable byte from Git blobs at the immutable commit. The repository pins that builder to LF checkout bytes through `.gitattributes`. The builder never reads website bytes from the mutable working tree. Only the explicit map in the committed builder can enter the artifact; Python source, Markdown documentation, Git metadata, databases, local operational state, and credentials are not copied recursively.

## Build

The website source must first exist in a reviewed commit. From that repository's top level, substitute the exact approved full commit ID:

```bash
python scripts/build_website.py --commit <approved-full-commit>
```

The command produces `dist/site-<full-commit>` and prints the resolved commit and exact artifact path. The output name is content-addressed by the immutable Git commit, not by a branch, tag, mutable `HEAD`, or working-tree state.

The builder:

1. resolves the supplied ref once to a full commit object;
2. reads only required Git blobs from that commit;
3. computes a deterministic SHA-256 manifest over artifact paths and bytes;
4. reserves the final commit-addressed directory without replacing an existing path;
5. writes files with exclusive creation and validates the exact allowlist and bytes;
6. writes the sibling completion marker only after validation;
7. validates the marker and artifact again before returning success.

It has no arbitrary output option, no shared build lock, and no cleanup path. Existing, incomplete, changed, unexpected, or reparse-point output fails closed and is never deleted or overwritten. An interrupted build can leave an incomplete commit-addressed directory without a valid completion marker; quarantine or rename that generated directory explicitly after inspection rather than making the builder guess ownership.

The release contract excludes a malicious process running as the same OS user after a successful build. Cooperative builds must use this builder and must not mutate another build's commit-addressed output.

## Verify

Run focused contracts:

```bash
uv run --no-sync python tests/test_landing_page.py -v
uv run --no-sync python tests/test_website_artifact.py -v
```

Run the repository's full verification command before a release decision. Then resolve and inspect the exact approved artifact:

```bash
COMMIT=$(git rev-parse --verify '<approved-full-commit>^{commit}')
python scripts/build_website.py --commit "$COMMIT"
ARTIFACT="dist/site-$COMMIT"
MARKER="dist/.site-$COMMIT.complete"
test -d "$ARTIFACT" && test -f "$MARKER"
python -m http.server 8765 --bind 127.0.0.1 --directory "$ARTIFACT"
```

Open <http://127.0.0.1:8765/> and <http://127.0.0.1:8765/th/> and verify:

1. desktop and narrow mobile layouts on both routes;
2. reciprocal `EN` / `TH` navigation and language-appropriate canonical/`hreflang` metadata;
3. keyboard access to the skip link, evidence tabs, both Alpha CTA buttons, modal close, and footer links;
4. modal close by button, outside click, and <kbd>Escape</kbd>;
5. no browser console errors or failed local asset loads;
6. the English CTA says `PREVIEW ONLY · NO DATA SENT`, the Thai CTA carries the equivalent no-send notice, and neither page sends a request;
7. `/404.html`, `/robots.txt`, and `/sitemap.xml` resolve from the built artifact, with both `/` and `/th/` listed in the sitemap.

Stop the local server with <kbd>Ctrl</kbd>+<kbd>C</kbd>.

> Python's local server does not apply Cloudflare `_headers` or `_redirects`. Validate those on a separately approved non-production Pages preview before custom-domain activation.

## Cloudflare Pages configuration

Use a **Direct Upload** Pages project so the approved commit-addressed directory is passed explicitly. Do not configure a mutable branch to build and deploy automatically. Under this contract, automatic production deployment remains disabled.

| Setting | Value |
|---|---|
| Project type | Cloudflare Pages Direct Upload |
| Framework preset | None |
| Upload directory | exact reviewed `dist/site-<full-commit>` path |
| Functions | none |
| Environment variables | none |
| Automatic production deployment | disabled |

After separate approval for an external preview, an authenticated operator may pass the exact reviewed artifact path to the supported Cloudflare Pages upload command. The command, project name, account, branch/preview target, commit ID, completion-marker digest, and rollback target must be recorded before execution. This runbook intentionally does not infer those environment-specific values or grant permission to execute the upload.

Do not add a Pages Function, form handler, analytics beacon, third-party script, or environment secret under this contract. A real invite channel requires a separate privacy/security design and approval.

## Preview gate

A Cloudflare Pages preview may be uploaded only after the repository/public-source gates are satisfied and a release owner explicitly approves that external action for the exact full commit and artifact. Before production or DNS changes, verify with the preview URL:

```bash
curl -fsSI https://<approved-preview-host>/
curl -fsS https://<approved-preview-host>/robots.txt
curl -fsS https://<approved-preview-host>/sitemap.xml
```

The response headers must include the reviewed `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, and embedding restrictions. Confirm that the CSP contains `connect-src 'none'`, `form-action 'none'`, and `frame-ancestors 'none'` and does not require `'unsafe-inline'`.

## Production gate

Production publication requires explicit release-owner approval for all of the following effects:

1. Cloudflare Pages production upload of one exact `dist/site-<full-commit>` artifact;
2. DNS/custom-domain mutation for `obveri.com` or `www.obveri.com`, including a reviewed Cloudflare Redirect Rule from `www` to the apex host; the Pages `_redirects` file intentionally handles paths only;
3. public repository state and the exact deploy commit;
4. completion-marker content/digest and final artifact verification evidence;
5. final content, security, privacy, and vulnerability-reporting links;
6. rollback target and operator.

Approval for source publication is not approval for deployment. Approval for a preview is not approval for DNS or production.

## Rollback

1. Stop further production uploads.
2. Identify the last known-good Cloudflare deployment whose full commit and commit-addressed artifact evidence were reviewed.
3. Promote or re-upload that exact artifact only with explicit release-owner approval.
4. Re-run the header, asset, link, CTA, and 404 checks against `https://obveri.com/`.
5. Record the failed and restored deployment identifiers, full commit IDs, artifact/marker digests, observed headers, timestamps, and reason without copying credentials.
6. If a safe prior deployment cannot be identified, fail closed: remove the custom-domain route or serve a reviewed static holding page only after separate approval. Do not improvise a dynamic fallback.

DNS rollback and repository rollback are separate effects. Never rewrite public Git history or mutate DNS as an inferred consequence of a website rollback.
