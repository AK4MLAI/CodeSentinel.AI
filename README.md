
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
