# Public Release Process

This process applies to the first public-source opening of Obveri. It does not authorize a release, repository visibility change, package publication, deployment, tag, or push.

## Initial public import

The recovered development repository remains private recovery evidence. Its branches, tags, reflogs, remotes, commit metadata, and other refs are not public release artifacts.

The initial public repository must be a **new repository** populated only from a **verified clean export** of one frozen candidate. Operators **must not push** any branches, tags, or refs from the private recovery repository to the public repository. Do not connect the private repository to the public destination as a push remote.

Create the initial public commit inside an isolated staging directory that contains the verified export and no `.git` directory. Use an approved GitHub `noreply` identity for both author and committer metadata. Re-run the public-export scanner, secret scan, package tests, artifact checks and candidate-digest verification against the staged bytes before any publication decision.

## Required evidence

The Ready-to-Open packet must bind all of the following to the same frozen candidate:

- candidate digest and exported-file inventory;
- public-export, secret, private-path, PII and sensitive-filename audit results;
- source and built-package tests;
- dependency lock, SBOM, provenance and checksums;
- supported-platform and accessibility evidence;
- independent review, residual risks and rollback plan;
- confirmation that the destination contains no refs or objects from the private recovery repository.

A content match in a synthetic fixture or opaque lock-file checksum may be classified as a false positive only when the review records its path, rule and rationale without copying sensitive matched values.

## Authority and rollback

Preparing or rehearsing the clean import is non-publishing work. Creating the remote repository, changing visibility, pushing the initial commit, creating a tag, publishing a package or activating a website requires **explicit release authorization** from the lead maintainer.

Before authorization, rollback is deletion of the local staging repository and its generated artifacts. After an authorized public opening, rollback follows the decision packet and must not expose the private recovery repository or rewrite public evidence without a separately approved incident plan.
