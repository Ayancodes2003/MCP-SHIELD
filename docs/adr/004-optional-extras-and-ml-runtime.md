# ADR 004: Optional extras and ML runtime

Context: transformers/torch are too heavy for a base install.

Decision: base install is small. Extras: `ml` (onnxruntime, tokenizers), `approvals` (langgraph), `otel`, `judge-anthropic`, `judge-openai`, `train`. The Tier 2 model is exported to ONNX offline and pulled on first use with a checksum (`mcp-shield models pull`). Extras are added to `pyproject.toml` in the milestone that needs them.

Alternatives rejected: torch/transformers at runtime (size, cold start); bundling model weights in the wheel (size, license).
