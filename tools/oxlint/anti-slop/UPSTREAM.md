# Vendored anti-slop rules

Source: https://github.com/dmmulroy/anti-slop

Revision: `e8c4880471b23ab7f216fba7b27d173a6ef07d4c`

The plugin was copied with the upstream installation script. The MIT license is
included in `LICENSE`. `package.json` declares the plugin's ES module format.

This repository owns the copied rules. Review upstream changes before replacing
them. Keep `@oxlint/plugins` and `oxlint` pinned to the same version.

The local copy includes only the five enabled rules and their shared dependencies.
The unused Effect plugin has been deleted; the repository does not use Effect.

## Local changes

The disabled `no-conditional-empty-object-spread`, `no-module-mocking`, and
`no-shape-in-symbol-names` rules were deleted along with their registrations.
Conditional omission can be correct, the mocking rule targets Jest/Vitest rather
than this project's node:test runner, and symbol-name restrictions do not establish
data contracts. The unused Effect plugin (`no-service-constructor-imports`) was
also deleted. Preserve these removals when updating the upstream copy.

Unused `shared/dictionary-types.ts`, `shared/function-parameters.ts`, and the
`hasVisibleTypeBinding` helper were deleted after checking the remaining imports.

`no-unknown-parameters` was removed from the plugin registration and its rule
file was deleted. It rejects truthful raw inputs in parsers, validators, and test
helpers, including callbacks that compare thrown values by identity. Its exception
for type-predicate subjects does not establish that other functions need a narrower
input type. Preserve this removal when updating the upstream copy.

`no-known-value-widening` and `no-unsafe-dictionary-type` were removed from the
plugin registration and their rule files were deleted. The former rejects
intentional concrete lookup tables. The latter rejects raw dictionaries in input
readers, parsers, validators, and test input helpers without distinguishing them
from data that should already have a validated domain type. Preserve both removals
when updating the upstream copy.

`no-runtime-typeof` was also removed from the plugin registration and its rule
file was deleted. Its type-guard exception does not distinguish correct parsing,
validation, callback checks, or narrowing of validated unions from incomplete
checks. Preserve this removal when updating the upstream copy.

`no-unknown-returns` was removed from the plugin registration and its rule file
was deleted. Property readers and JSON decoders may truthfully return `unknown`
until their callers validate the values. The rule does not determine whether a
function has established a stronger contract. Preserve this removal when updating
the upstream copy.

`require-safety-comment-for-type-assertion` was removed from the plugin registration
and its rule file was deleted. It verifies a comment marker, not the asserted
invariant, and also rejects safe widening to `unknown`. Keep explanations of
non-obvious invariants in review guidance and keep the type-aware unsafe-assertion
rule enabled. Preserve this removal when updating the upstream copy.

`no-object-parameters` was removed from the plugin registration and its rule file
was deleted. It rejects legitimate object-level operations, such as enumerating
keys, without checking whether a function needs a more specific field contract.
Preserve this removal when updating the upstream copy.

See `AGENTS.md` at the repository root for type guidance. Review positive fixture
contracts and preserve validated types downstream; lint cannot establish these
properties by prohibiting dictionary syntax.
