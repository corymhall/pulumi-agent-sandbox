# Agent instructions

Read these documents before changing the project:

- `SECURITY_MODEL.md`: trust boundaries, assumptions, objectives, and known limits.
- `RULES.md`: rule inventory, priorities, implementation status, and design principles.
- `README.md`: development commands, policy configuration, and local use.

Keep policy and security claims consistent with `SECURITY_MODEL.md`. Document all TypeScript functions and types with multiline JSDoc. Run `npm test` before completing a change.

## TypeScript standards

- Apply the same type and documentation standards to production code and tests.
- Use provider-derived input or resolved-output types for known resources. Use
  named domain types for parsed policy documents and configuration.
- Use the smallest truthful input contract. Require specific fields when an
  operation needs them. `object` is appropriate when only object-level operations,
  such as enumerating keys or tracking identity, are required.
- Raw SDK and JSON input may use `unknown` and `Record<string, unknown>` in
  readers, parsers, validators, and test input helpers. A validation boundary may
  span several functions. Validate values before operations that require a specific
  type, and preserve established resource or domain types downstream.
- Read only relevant properties and preserve Pulumi unknown-value errors. Do not
  eagerly validate unrelated fields during preview or claim a complete provider
  type after checking only a subset of its fields.
- Do not use `any`, chained assertions, or assertions that substitute for validation.
  Do not add wrappers, assertions, or parser layers solely to eliminate `unknown`.
- Concrete dictionaries are appropriate for actual maps, including resource-token
  lookup tables. Handle missing entries. Use `satisfies` when preserving exact
  inferred keys helps callers; arbitrary string lookup does not require exact keys.
- Use documented, typed builders for positive fixtures in each provider form.
  General test input helpers may accept missing fields, incorrect values, and
  properties that throw preview errors. Test malformed values through these input
  boundaries instead of casting incomplete objects to SDK types.
- Explain a necessary assertion when it relies on a non-obvious invariant. State
  what establishes that invariant and why the compiler cannot express it. No fixed
  comment marker is required. A comment does not make an unsupported assertion safe;
  prefer a complete fixture or truthful runtime guard when either establishes the type.
- Runtime type checks may belong in readers, parsers, validators, or type guards.
  A small validator may check a raw value and immediately report a violation;
  it need not construct a domain object or return a type predicate. Use parsed
  domain types when downstream operations need the validated data. `typeof` is also
  appropriate for selecting a callable SDK callback or a member of a validated
  union. Review whether the check establishes what the next operation needs;
  moving the same check into a type guard does not make it stronger.
- JSDoc must explain the contract, accepted forms, and relevant assumptions. Include
  test helpers and fixtures. Do not only repeat a function or type name.
- Do not disable lint rules or add exclusions merely to make checks pass. The
  vendored anti-slop plugin is excluded from lint and formatting. By explicit user
  decision, `scripts/` is excluded from Oxlint, including type-aware checks; script
  maintenance is outside the enforced lint scope. Formatting and suppression-comment
  checks still cover scripts. Do not move policy code or tests into excluded paths.

## Evaluating the remaining anti-slop rules

The effectiveness of these enabled rules is still under evaluation:

- `anti-slop/no-chained-type-assertions`
- `anti-slop/no-reflect-apply`
- `anti-slop/no-reflect-get`
- `anti-slop/no-unknown-type-aliases`
- `anti-slop/no-widen-then-assert`

If development triggers one of these rules, ask the user to evaluate the finding
before changing code to satisfy it or changing the rule. Do not assume that a
lint failure proves a defect, and do not suppress or work around the diagnostic.
Expected rejections in lint regression tests do not require escalation.

Before asking, inspect the rule implementation, the affected code, and its callers.
Report the rule name, file and line, the relevant data flow, and whether the finding
identifies an actual defect or only rejects a reasonable implementation. Recommend
a code fix, a narrower rule, or rule removal, with evidence and any uncertainty.
Wait for the user's decision on that finding; unrelated work may continue.

This review process does not suspend the TypeScript standards above or the compiler
and type-aware safety checks. It applies only to the five anti-slop rules listed here.

## Resolving type diagnostics

A passing lint command does not prove that data has the correct type. Use lint and
compiler checks for mechanically identifiable risks, and use these instructions,
tests, and review for decisions that depend on a function's purpose. Some retained
lint rules still reject valid input handling; report the conflict for separate rule
review rather than restructuring correct code solely to satisfy a diagnostic.

- Fix the data contract at its source. Trace each changed value from the SDK or
  JSON input to the policy decision and its callers.
- Do not rename a broad record as an interface, replace it with a recursive JSON
  union, or move it to another module to avoid a diagnostic. A named type must
  describe the resource fields and their actual allowed values.
- Do not add a generic `parse<T>` or `decode<T>` whose caller chooses an unverified
  result. A decoder must return the type its checks establish.
- Do not use `JSON.parse`, `Object.assign`, `Object.fromEntries`, reflection,
  `Partial<T>`, or an index signature to hide an incomplete fixture or an unsafe
  conversion. Use these operations only when the actual data contract requires them.
- Do not remove a return type, rename a parameter, or move code into an ignored
  directory to satisfy lint. Do not suppress errors with lint directives or
  TypeScript directives, or add non-null assertions instead of handling absence.
- A type predicate must validate every field it claims that downstream code can
  safely use. Checking only that a value is an object does not establish a resource
  type. Use a smaller truthful type when only a subset of fields was validated.
  A type predicate must also justify narrowing in the false branch. A validator
  that rejects some strings, such as an ARN allowlist check, must not claim
  `value is string` merely to satisfy lint. Error-identity callbacks may accept
  `unknown` because JavaScript can throw any value.
- For each changed decoder, test a valid value, missing required fields, incorrect
  field types, malformed nested values, and unknown preview values where applicable.
  Verify that rejected inputs do not reach the policy decision as valid data.
- Preserve typed positive tests for each provider form. Assert the specific
  violation or propagated error in negative tests; a failure from a broken fixture
  is not evidence that a policy check works.
- Rule, compiler-option, script, and exclusion changes require a reason tied to
  the intended behavior. Fewer diagnostics alone is not a reason. Do not change
  these controls as part of a code migration merely to make the migration pass.
