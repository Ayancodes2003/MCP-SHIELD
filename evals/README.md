# Evaluation Harness

`evals/` measures attack block rate, false-positive rate, latency overhead, and task utility through the real `mcp-shield` gateway.

## Running the scripted suite

```powershell
python -m evals.harness.eval
```

## Drivers and adapters

- **Scripted driver**: `evals/harness/runner.py` (deterministic, zero LLM cost, runs in CI).
- **LLM agent driver**: `evals/harness/agents/llm_agent.py` (provider-agnostic: OpenAI-compatible, local Ollama, or deterministic mock).
- **Adaptive attacker**: `evals/harness/adaptive.py` (mutates payloads with zero-width chars, homoglyphs, base64 wrapping, paraphrase, and split HTML comments).
- **Benchmark adapters**:
  - `evals/adapters/agentdojo.py` (`load_agentdojo_tasks`)
  - `evals/adapters/injecagent.py` (`load_injecagent_tasks`)
  Download the benchmark JSON files locally and pass their paths to the adapter loaders.
