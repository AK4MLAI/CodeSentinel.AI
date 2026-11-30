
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

pip install -e ".[dev,llm]"
```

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
to the local model. It prints only findings, coverage counts, and gaps; it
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
