
# CodeSentinel

Repository-aware AI Code Review Agent.

## Objectives

- Analyze Git commits and commit ranges.
- Understand repository changes.
- Apply engineering standards.
- Identify security, correctness and architectural issues.
- Generate evidence-based code review reports.

## Technology

- Python 3.11+
- Native Git CLI
- Pydantic
- PyYAML
- Ollama / configurable LLM providers
- Pytest

## Development Setup

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev,llm,cacra]"
```

## Change-Aware Context Resolver Agent (CACRA)

Run `analyze` for a commit or range, then use `context` with its JSON report.
CACRA currently resolves Java source. Install the optional Java parser and use
a locally installed Ollama model with cloud features disabled
(`OLLAMA_NO_CLOUD=1`). Pass the same `--config` to both commands so CACRA also
excludes matching files when looking for dependencies. Add `--repo` to `context`
if the report's repository has moved.

```powershell
pip install -e ".[dev,llm,cacra]"
codesentinel analyze HEAD --repo 'C:\path\to\repo' --config analyzer.yml --output original.json
codesentinel context original.json --config analyzer.yml --model YOUR_LOCAL_MODEL |
    Set-Content -Encoding UTF8 context.json
```

CACRA uses the exact Git revisions in the input, not the working tree. It searches
for relevant Java symbols using Git, then parses only matching, bounded candidates.
It does not send the Commit Analyzer report or upload files wholesale. One model
request receives change metadata, dependency paths, and line-anchored excerpts.
The JSON evidence payload is capped at 16,000 UTF-8 bytes; the resolver
reads at most 48 Java files per revision (128 KiB per file) and returns at most
32 excerpts (1 KiB each).

The versioned JSON report contains:

- `changes`: changed files and declarations on the base and target sides.
- `direct_dependencies` and `indirect_dependencies`: one- and two-step paths from
  changed declarations. Steps retain the real direction of the call, class or
  method reference, inheritance, interface implementation, or override.
- `related_tests` and `snippets`: linked test declarations and excerpts with Git
  paths, sides, line numbers, and evidence IDs. `recommended_snippet_ids` is the
  model's selection from the evidence it received.
- `risk` and `routes`: preliminary impact and recommendations for all nine
  specialist reviews. A confirmed plain-message edit in an existing low-severity
  logger call stays low risk and does not trigger architecture, database, or
  security review. New logging calls, log-level changes, computed arguments, and
  audit messages do not receive that override. Downstream components can follow
  route `evidence_ids` to changes, dependency paths, or snippets; `not_assessed`
  means evidence was insufficient to rule out the review.
- `gaps`, `status`, and `model_status`: unsupported source, omitted evidence,
  ambiguous call targets, and model failures are explicit. `partial` and `failed`
  exit with code 1 but still print available results.

Java resolution is static and best-effort, not a compiler or a build. It does not
infer runtime dispatch, framework wiring, reflection, or same-arity overload
types. Non-Java changes can inform risk and routing through analyzer metadata but
do not contribute structural relationships. `complete` means the bounded
analysis and assessment ran without a reported gap, not that every dependency
was found. CACRA only recommends specialist agents; it does not run them.
Keep the output local: it can contain private source excerpts.

To log the exact Ollama request and raw response, add `--trace` and choose a new
file. Tracing is off by default. It records the request and response even if
CACRA rejects the model output, or a transport error if no response arrived.
Keep traces local and do not commit them: the request contains source excerpts.

```powershell
codesentinel context original.json --config analyzer.yml --model YOUR_LOCAL_MODEL `
    --trace .\logs\cacra.jsonl | Set-Content -Encoding UTF8 context.json
Get-Content .\logs\cacra.jsonl
```

## Architecture review

Run the Architecture Review Agent on a CACRA report. It checks for regressions
in SOLID, coupling, separation of concerns, layering, dependency direction,
design patterns, domain boundaries, and API design. It does not impose a
specific layering convention or recommend a pattern without evidence of a
concrete problem.

```powershell
codesentinel architecture .\context.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\architecture.jsonl | Set-Content -Encoding UTF8 architecture.json
```

The agent sends up to 24 separate requests to local Ollama, one per changed
file with available evidence. Each request includes only that change and
its linked excerpts and dependency paths, capped at 8,000 UTF-8 bytes of
evidence. Calls and inheritance links are prioritized over incidental
references. It does not reread the Git repository or depend on CACRA's
model succeeding; it uses the local evidence CACRA already collected.

Findings identify the change, category, architectural consequence,
recommended fix, and evidence IDs that resolve in the CACRA report. Missing
local evidence, omitted evidence, and failed model batches are reported as
gaps; other batches continue. `partial` and `failed` exit with code 1 and
still print the report. An empty findings list does not prove that the
architecture is sound. Tracing is optional; keep traces local because they
can contain source excerpts.

## Database review

The Database Review Agent checks changed SQL, migrations, and database-related
application code for indexes, constraints, N+1 queries, transaction boundaries,
locking, query performance, pagination, schema compatibility, and migration
safety. It uses the Commit Analyzer report so it can review SQL and changelogs
even when CACRA cannot parse them. The optional CACRA report must cover the same
base and target and can add related call paths and source excerpts; its own model
call does not need to succeed. Use the same analyzer exclusions for both reports.

```powershell
codesentinel database .\original.json --context .\context.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\database.jsonl | Set-Content -Encoding UTF8 database.json
```

The agent makes up to 24 bounded requests to local Ollama. Each contains one
primary diff hunk and, when available, supporting hunks that name the same SQL
table and linked CACRA evidence. The evidence payload is capped at 9,000 UTF-8 bytes.
Findings cite the primary hunk and can cite other supplied evidence. Hunk IDs
resolve to paths and base/target line ranges in `hunk_evidence`; supplemental
snippet and dependency IDs resolve in the CACRA report. Missing or omitted
evidence and failed batches are gaps; `partial` and `failed` exit with code 1
and still print JSON. The agent does not connect to a database, run migrations,
or verify query plans. Keep optional traces local: they can contain source excerpts.

## Security review

The Security Review Agent checks changed code for injection, authentication,
authorization, secrets, PII exposure, unsafe logging, serialization,
deserialization, SSRF, and path traversal. Run it on a Commit Analyzer report:

```powershell
codesentinel security .\original.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\security.jsonl | Set-Content -Encoding UTF8 security.json
```

It sends up to 24 redacted diff hunks to a local Ollama model, capped at 8,000
UTF-8 bytes per evidence payload. Paths, file blobs, and non-source formats are
not sent. Known secret patterns are checked locally. Literals and common sensitive patterns are masked,
and uncertain hunks are omitted. Masking is best-effort: use analyzer exclusions
for secret-bearing paths and private data, and keep Ollama cloud features disabled
(`OLLAMA_NO_CLOUD=1`). Unlike the other review traces, the security trace records
only batch sizes and outcomes, not prompts or raw responses.

Findings identify the affected control, the changed line, and a standard
remediation. The model cannot emit free-text findings. The agent does not run
code, send test payloads, or connect to a target. Coverage gaps are listed in
the report; `partial` and `failed` exit with code 1. An empty findings list is
not a security assurance.

### Dependency advisories

Add `--advisories` to compare newly introduced exact versions from pinned
requirements files, npm package lockfiles with `packages` entries, and Gradle
lockfiles against an operator-managed local advisory snapshot. The agent does
not fetch advisories, resolve version ranges, or infer vulnerabilities from
version changes. Missing, stale, and unsupported coverage is reported as a gap.
Supply an up-to-date snapshot (at most 30 days old) from a trusted source, not
from the repository under review. Its JSON has `generated_on` (UTC date),
`ecosystems` (`PyPI`, `npm`, or `Maven`), and `advisories`. Each advisory has
`id`, `ecosystem`, `package`, an explicit `affected_versions` list, and
`severity` (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`). Maven package names use
`group:artifact`.

## Performance review

The Performance Review Agent checks changed code and configuration for
algorithmic complexity, database query costs, memory use, large collections,
network calls, blocking operations, thread pools, and Kafka throughput.

```powershell
codesentinel performance .\original.json --context .\context.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\performance.jsonl | Set-Content -Encoding UTF8 performance.json
```

`--context` is optional and must cover the same base and target. The agent
uses CACRA's local excerpts and dependency paths, even if CACRA's model
call failed. It sends at most 24 requests to local Ollama, each containing
one primary diff hunk and linked evidence within a 9,000 UTF-8 byte budget.
Documentation-only changes are skipped. Use the same analyzer exclusions
for both reports and keep optional traces local because they can contain source.

Findings cite a changed line and explain when the extra cost matters, how to
address it, and what to measure. This is static review: the agent does not
run benchmarks, inspect query plans, or connect to a Kafka cluster. Missing
evidence or failed model batches are reported as gaps. `partial` and `failed`
exit with code 1 and still print JSON.

## Concurrency review

The Concurrency Review Agent checks race conditions, transactions, locking,
thread safety, idempotency, duplicate processing, optimistic locking,
distributed concurrency, Kafka processing, and database isolation.

```powershell
codesentinel concurrency .\original.json --context .\context.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\concurrency.jsonl | Set-Content -Encoding UTF8 concurrency.json
```

`--context` is optional and must cover the same base and target. The agent
uses CACRA's local evidence even if CACRA's model call failed. Each local
Ollama request contains separate base and target excerpts for one changed
hunk plus linked evidence, capped at
9,000 UTF-8 bytes and 24 requests per run. Use the same analyzer exclusions
for both reports; optional traces can contain source.

Findings cite a changed line and explain the shared state, interleaving or
failure window, observable consequence, suggested fix, and how to verify it.
This is static review; it does not execute concurrent tests, connect to Kafka
or a database, or assume runtime isolation or delivery guarantees. Missing
evidence or failed batches are gaps. `partial` and `failed` exit with code 1
and still print JSON.

## Error handling review

The Error Handling Review Agent checks changed failure paths for inappropriate
or swallowed exceptions, lost causes, misleading error responses, missed
cleanup, retry and recovery errors, inconsistent transaction state, and
diagnostic or error-contract regressions. It reviews failure behavior, not
general correctness.

```powershell
codesentinel error-handling .\original.json --context .\context.json --model YOUR_LOCAL_MODEL `
    --trace .\logs\error-handling.jsonl | Set-Content -Encoding UTF8 error-handling.json
```

`--context` is optional and must cover the same base and target. The agent
uses linked callers, callees, and test excerpts as evidence, even if CACRA's
model call failed. Missing tests alone are not a finding. Up to 24 local model
requests each send one changed hunk and relevant evidence, with a 9,000 UTF-8
byte cap per request. Use the same analyzer exclusions for both reports and
keep traces local because they can contain source.

Findings cite changed lines and include the triggering failure, likely impact,
severity, confidence, recommended fix, and a verification scenario. These
are static findings, not reproduced defects. Missing evidence is reported
in `gaps`, not as a finding. `partial` and `failed` exit with code 1 and still
print JSON.

## Standards review

The Standards Review Agent checks changed code for project-specific naming,
formatting, reuse, API, documentation, Java and Spring, maintainability,
dependency declaration, and configuration conventions. It does not impose
general style preferences or review functional correctness.

```powershell
codesentinel standards .\original.json --model YOUR_LOCAL_MODEL `
    --context .\context.json --guidelines .\guidelines.json --checks .\checks.json |
    Set-Content -Encoding UTF8 standards.json
```

All three evidence options are optional. `--context` takes a CACRA report
for the same base and target; it supplies related source excerpts. A finding
must cite a supplied project rule, a pattern evidenced by at least two
established peer files, or a contradiction between a comment and the code.
Without that evidence the agent does not turn a preference into a rule.

`--guidelines` contains selected rules from project policy or configuration:

```json
{"guidelines":[{"source":"CONTRIBUTING.md#spring","rule":"Services use constructor injection.","paths":["src/main/java/*"]}]}
```

The optional `paths` patterns match repository-relative paths with `/`;
omitting them applies the rule to all paths. `--checks` accepts normalized
diagnostics from an existing Checkstyle, Spotless, PMD, or custom check run:

```json
{"commit":"TARGET_SHA","diagnostics":[{"tool":"Checkstyle","rule":"MethodName","path":"src/main/java/Example.java","line":12,"message":"Method name violates the naming pattern."}]}
```

Use the full target SHA and a one-based target line. The agent does not run
those tools. It lists applicable diagnostics separately and suppresses a
model finding on the same line unless it cites the diagnostic and adds
independently supported project context. Findings include the changed
line, applicable standard, evidence IDs, and a compliant alternative.

The review sends at most 24 local model requests, capped at 9,000 UTF-8 bytes
of evidence each. Use the same exclusions for the input reports and keep
optional `--trace` output local. Missing or omitted evidence is reported
in `gaps`; `partial` and `failed` exit with code 1 and still print JSON.

## Maintainability review

The Maintainability Review Agent checks whether changed code adds a concrete
cost to future changes or isolated tests. It looks for unnecessary complexity,
duplicated rules, mixed responsibilities, coupling, needless or rigid
abstractions, hard-to-follow logic, testability barriers, brittle assumptions,
and divergence from established architecture. Ordinary naming and formatting
belong to Standards Review, and missing tests alone are not a finding.

```powershell
codesentinel maintainability .\original.json --model YOUR_LOCAL_MODEL `
    --context .\context.json --trace .\logs\maintainability.jsonl |
    Set-Content -Encoding UTF8 maintainability.json
```

`--context` is optional and must cover the same base and target. The agent
uses CACRA's local paths and snippets even if CACRA's model call failed.
It can also surface up to three similar excerpts from other visible diff
hunks per request. These are comparison candidates, not detected defects.
It sends up to 24 requests to local Ollama, each capped at 9,000 UTF-8 bytes
of evidence. Keep optional traces local because they can contain source.

Findings cite a changed line, describe a specific change or test scenario
and its maintenance cost, and suggest a verifiable improvement. The report
marks findings that cite supporting evidence beyond the primary hunk.
Architectural drift requires evidence of an established pattern in another
file. Excerpt IDs in `similar_evidence` resolve to target paths and lines; CACRA IDs resolve
in the input context report. `partial` and `failed` exit with code 1 and
still print JSON.

## Testing review

The Testing Review Agent checks unit and integration tests, negative paths,
boundary conditions, regression assertions, concurrency, and database behavior.
It reviews changed behavior and available test assertions; it does not run
tests or measure coverage.

```powershell
codesentinel testing .\original.json --model YOUR_LOCAL_MODEL `
    --context .\context.json --trace .\logs\testing.jsonl |
    Set-Content -Encoding UTF8 testing.json
```

`--context` is optional and must cover the same base and target. The agent
prioritizes linked CACRA test evidence even if CACRA's model call failed.
It can also include up to two companion hunks linking a changed test and
production file by conventional names when the match is unambiguous.
Name matches are candidates, not proof of coverage. Each of up to 24 local
model requests carries one primary hunk and supporting evidence within a
9,000 UTF-8 byte budget. Keep optional traces local because they can contain source.

Findings cite a changed line and give a concrete test scenario and expected
result. `test_regression` must cite a changed test line; `coverage_suggestion`
recommends a case not demonstrated by the evidence without claiming no such
test exists. IDs in `test_evidence` and `production_evidence` resolve to
companion diffs; CACRA IDs resolve in the input context report. Gaps are
reported separately.
`partial` and `failed` exit with code 1 and still print JSON.

## Correctness review

Run the Commit Analyzer first, then review its report using a locally installed
Ollama model. Start Ollama with cloud features disabled (`OLLAMA_NO_CLOUD=1`)
before reviewing private code. Use an analyzer config to exclude secret-bearing
files before generating the input report.

```powershell
codesentinel analyze HEAD --repo 'C:\path\to\repo' --config analyzer.yml --output original.json
codesentinel review original.json --model YOUR_LOCAL_MODEL |
    Set-Content -Encoding UTF8 correctness.json
```

The review sends each available text hunk and its surrounding diff context
to the local model. It checks for logic errors, null handling, edge cases,
incorrect assumptions about data or API contracts, invalid state transitions,
and exception handling regressions. It prints only findings, coverage counts, and gaps; it
does not copy the diff or modify the original report. Findings must cite an
added or deleted line. Binary changes, excluded paths, and missing, oversized,
or truncated hunks are listed as gaps; `partial` and `failed` exit with code 1.
`complete` means the supplied changes were processed, not that they are
bug-free. V1 does not build the project, run tests, or verify behavior that
requires context outside the hunk.

To debug a finding that was rejected, add `--trace` and choose a new file:

```powershell
codesentinel review original.json --model YOUR_LOCAL_MODEL --trace .\logs\ollama.jsonl |
    Set-Content -Encoding UTF8 correctness.json
```

The trace records each request (system prompt, diff and schema) followed by
its raw response, even if the review rejects the finding. It is off by default
and does not change the report. Trace files can contain private source; keep
them local and do not commit them. To display the model's answer for each
successful request in PowerShell:

```powershell
Get-Content .\logs\ollama.jsonl | ForEach-Object {
    $entry = $_ | ConvertFrom-Json
    if ($entry.event -eq 'response' -and $entry.status_code -eq 200) {
        ($entry.body | ConvertFrom-Json).message.content
    }
}
```
