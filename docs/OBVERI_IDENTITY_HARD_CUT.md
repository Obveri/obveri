# Obveri Identity Hard Cut

**Status:** accepted
**Scope:** repository, packages, commands, integrations, protocols, storage, documentation, and skills

## Decision

Obveri is the only supported identity. The transition is a breaking reset, not a compatibility migration.

Imports, launchers, shims, skills, namespaces, and protocol or storage identifiers associated with the retired identity are intentionally unsupported. The repository provides no forwarding package, command alias, generated skill alias, namespace bridge, data reader, or other compatibility fallback.

## Migration effects

Users and integrations must:

1. install the `obveri` distribution;
2. import only `obveri` modules;
3. invoke only `obveri` and `obveri-broker`;
4. install only the `/obveri` skill;
5. create new configuration and state using documented Obveri identifiers; and
6. regenerate candidate-bound evidence with the current Obveri code and commands.

State or evidence created under the retired identity is not accepted through a fallback path. Operators must preserve any externally required archive outside the active product tree, then perform a fresh Obveri setup. Renaming historical records would falsify what was tested, so obsolete point-in-time verification documents are removed rather than rewritten.

## Non-goals

This decision does not promise automatic conversion, dual-read storage, import forwarding, command redirection, protocol negotiation, or a grace period. It does not change the documented runtime assurance boundary or claim that current tests validate an earlier identity.

## Verification rule

Source and built artifacts must contain no retired identity token. Current documentation may refer to the neutral phrase `retired identity` only. Release gates must scan both source and produced distributions and fail on residue.