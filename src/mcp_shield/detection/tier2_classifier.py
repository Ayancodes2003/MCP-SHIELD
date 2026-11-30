"""Tier 2: ONNX transformer classifier with sliding-window chunking (target < 30 ms CPU)."""

from __future__ import annotations

import math
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

import httpx

from mcp_shield.config import Tier2Config
from mcp_shield.detection.schemas import DetectionContext, Detector, Finding

_HF_BASE = "https://huggingface.co"


class ClassifierBackend(Protocol):
    """Inference backend returning injection probabilities for one or more text chunks."""

    def score_text(self, text: str, max_length: int, stride: int) -> tuple[float, int]:
        """Return (max_injection_probability, chunk_count)."""
        ...


def _softmax_prob(logits: Sequence[float], index: int) -> float:
    if not logits:
        return 0.0
    if len(logits) == 1:
        # Single-logit binary output: sigmoid
        x = float(logits[0])
        return 1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, x))))
    m = max(float(v) for v in logits)
    exps = [math.exp(float(v) - m) for v in logits]
    total = sum(exps)
    if total <= 0:
        return 0.0
    idx = min(max(index, 0), len(exps) - 1)
    return exps[idx] / total


def sliding_windows(token_ids: list[int], max_length: int, stride: int) -> list[list[int]]:
    """Split `token_ids` into overlapping windows of at most `max_length` tokens."""
    if max_length <= 0:
        raise ValueError("max_length must be positive")
    if len(token_ids) <= max_length:
        return [token_ids] if token_ids else []
    step = max(1, max_length - max(0, stride))
    windows: list[list[int]] = []
    start = 0
    while start < len(token_ids):
        end = start + max_length
        windows.append(token_ids[start:end])
        if end >= len(token_ids):
            break
        start += step
    return windows


class OnnxClassifierBackend:
    """ONNX Runtime + HuggingFace `tokenizers` CPU inference backend."""

    def __init__(
        self,
        model_path: Path,
        tokenizer_path: Path,
        *,
        injection_label_index: int = 1,
        intra_op_num_threads: int = 2,
    ) -> None:
        try:
            import onnxruntime as ort  # type: ignore[import-not-found]
            from tokenizers import Tokenizer  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("Tier 2 classifier requires the 'ml' extra: pip install 'mcp-shield[ml]'") from exc

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = intra_op_num_threads
        self._session = ort.InferenceSession(str(model_path), opts, providers=["CPUExecutionProvider"])
        self._tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self._input_names = {inp.name for inp in self._session.get_inputs()}
        self._label_index = injection_label_index

    def score_text(self, text: str, max_length: int, stride: int) -> tuple[float, int]:
        encoded = self._tokenizer.encode(text)
        ids: list[int] = list(encoded.ids)
        if not ids:
            return 0.0, 0
        # Reserve 2 tokens if special tokens are expected, or use raw windows
        windows = sliding_windows(ids, max_length, stride)
        max_prob = 0.0
        for chunk in windows:
            feed: dict[str, Any] = {"input_ids": [chunk]}
            if "attention_mask" in self._input_names:
                feed["attention_mask"] = [[1] * len(chunk)]
            if "token_type_ids" in self._input_names:
                feed["token_type_ids"] = [[0] * len(chunk)]
            outputs = self._session.run(None, feed)
            logits = [float(v) for v in outputs[0][0]]
            prob = _softmax_prob(logits, self._label_index)
            if prob > max_prob:
                max_prob = prob
        return max_prob, len(windows)


class Tier2Classifier:
    """Tier 2 prompt-injection classifier implementing the `Detector` protocol."""

    def __init__(
        self,
        backend: ClassifierBackend,
        *,
        max_length: int = 512,
        stride: int = 128,
        max_chars: int = 200_000,
    ) -> None:
        self._backend = backend
        self._max_length = max_length
        self._stride = stride
        self._max_chars = max_chars

    def analyze(self, text: str, context: DetectionContext) -> Finding:
        """Score `text` with sliding-window inference and return a Tier 2 Finding."""
        t0 = time.perf_counter()
        if not text or not text.strip():
            return Finding(score=0.0, label="benign", tier=2, latency_ms=(time.perf_counter() - t0) * 1000)

        sample = text[: self._max_chars]
        prob, chunks = self._backend.score_text(sample, self._max_length, self._stride)
        score = max(0.0, min(1.0, float(prob)))
        label = "prompt_injection" if score >= 0.5 else "benign"
        evidence = [f"tier2_onnx:prob={score:.3f},chunks={chunks},kind={context.kind}"] if score >= 0.5 else []
        return Finding(
            score=score,
            label=label,
            tier=2,
            evidence=evidence,
            latency_ms=(time.perf_counter() - t0) * 1000,
        )


def default_model_dir(model_id: str) -> Path:
    """Default cache location for a downloaded Tier 2 model."""
    safe = model_id.replace("/", "--")
    return Path.home() / ".cache" / "mcp-shield" / "models" / safe


def resolve_model_files(cfg: Tier2Config) -> tuple[Path, Path]:
    """Locate `model.onnx` and `tokenizer.json` in `cfg.model_dir` or default cache."""
    base = Path(cfg.model_dir) if cfg.model_dir else default_model_dir(cfg.model_id)
    onnx_candidates = [base / "model.onnx", base / "onnx" / "model.onnx"]
    model_path = next((p for p in onnx_candidates if p.is_file()), onnx_candidates[0])
    tokenizer_path = base / "tokenizer.json"
    return model_path, tokenizer_path


def build_tier2(cfg: Tier2Config, max_chars: int = 200_000) -> Detector | None:
    """Construct Tier 2 detector when `cfg.enabled` is True, else return None."""
    if not cfg.enabled:
        return None
    model_path, tokenizer_path = resolve_model_files(cfg)
    if not model_path.is_file() or not tokenizer_path.is_file():
        raise FileNotFoundError(
            f"Tier 2 model files not found ({model_path}, {tokenizer_path}); run `mcp-shield model pull`"
        )
    backend = OnnxClassifierBackend(
        model_path,
        tokenizer_path,
        injection_label_index=cfg.injection_label_index,
        intra_op_num_threads=cfg.intra_op_num_threads,
    )
    return Tier2Classifier(backend, max_length=cfg.max_length, stride=cfg.stride, max_chars=max_chars)


def pull_model(model_id: str, dest: Path | None = None, *, timeout_s: float = 120.0) -> Path:
    """Download ONNX model and tokenizer.json from HuggingFace Hub into `dest`."""
    target = dest or default_model_dir(model_id)
    target.mkdir(parents=True, exist_ok=True)

    files = {
        "tokenizer.json": ["tokenizer.json"],
        "model.onnx": ["onnx/model.onnx", "model.onnx"],
    }
    with httpx.Client(follow_redirects=True, timeout=timeout_s) as client:
        for local_name, remote_candidates in files.items():
            out_path = target / local_name
            if out_path.is_file():
                continue
            downloaded = False
            for remote in remote_candidates:
                url = f"{_HF_BASE}/{model_id}/resolve/main/{remote}"
                with client.stream("GET", url) as resp:
                    if resp.status_code == 404:
                        continue
                    resp.raise_for_status()
                    tmp = out_path.with_suffix(".part")
                    with tmp.open("wb") as fh:
                        for chunk in resp.iter_bytes():
                            fh.write(chunk)
                    tmp.replace(out_path)
                    downloaded = True
                    break
            if not downloaded:
                raise RuntimeError(f"Could not download {local_name} from {model_id}")
    return target
