"""Detection cascade: Tier 1 -> Tier 2 -> Tier 3 with short-circuit, caching and fail modes."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict

from mcp_shield.config import DetectionConfig
from mcp_shield.detection.schemas import DetectionContext, DetectionResult, Detector, Finding, Judge
from mcp_shield.detection.tier1_rules import Tier1Detector

log = logging.getLogger(__name__)


class DetectionPipeline:
    """Runs detectors in order; records per-tier latency and contribution."""

    def __init__(
        self,
        cfg: DetectionConfig,
        tier1: Detector | None = None,
        tier2: Detector | None = None,
        judge: Judge | None = None,
    ) -> None:
        self._cfg = cfg
        self._tier1: Detector = tier1 or Tier1Detector(max_chars=cfg.max_scan_chars)
        self._tier2 = tier2
        self._judge = judge
        self._cache: OrderedDict[str, DetectionResult] = OrderedDict()

    @staticmethod
    def _key(text: str, ctx: DetectionContext) -> str:
        known = "|".join(sorted(ctx.known_tools))
        return hashlib.sha256(f"{ctx.kind}\x00{known}\x00{text}".encode()).hexdigest()

    def _finalize(self, findings: list[Finding], tier_latency: dict[int, float]) -> DetectionResult:
        fired = sorted({f.tier for f in findings if f.score > 0})
        top = max(findings, key=lambda f: f.score, default=None)
        labels = sorted({f.label for f in findings if f.score >= 0.5 and f.label != "benign"})
        return DetectionResult(
            max_score=top.score if top else 0.0,
            labels=labels,
            tiers_fired=fired,
            findings=findings,
            tier_latency_ms=tier_latency,
        )

    async def analyze(self, text: str, ctx: DetectionContext, read_only: bool = False) -> DetectionResult:
        """Scan `text`. Detector errors follow the configured fail mode and are recorded on the result."""
        if not self._cfg.enabled:
            return DetectionResult()
        key = self._key(text, ctx)
        cached = self._cache.get(key)
        if cached is not None:
            self._cache.move_to_end(key)
            return cached.model_copy(update={"cache_hit": True})

        findings: list[Finding] = []
        latency: dict[int, float] = {}
        error: str | None = None
        judge_called = False

        f1 = self._tier1.analyze(text, ctx)
        findings.append(f1)
        latency[1] = f1.latency_ms
        score = f1.score

        if score < self._cfg.block_threshold:
            if self._tier2 is not None:
                try:
                    t0 = time.perf_counter()
                    f2 = await asyncio.to_thread(self._tier2.analyze, text, ctx)
                    f2.latency_ms = (time.perf_counter() - t0) * 1000
                    findings.append(f2)
                    latency[2] = f2.latency_ms
                    score = max(score, f2.score)
                except Exception as exc:  # detector failure must not crash the gateway
                    error = f"tier2: {exc.__class__.__name__}"
            t3 = self._cfg.tier3
            if self._judge is not None and error is None and t3.low <= score < t3.high:
                judge_called = True
                try:
                    f3 = await asyncio.wait_for(self._judge.analyze(text, ctx), timeout=t3.timeout_s)
                    findings.append(f3)
                    latency[3] = f3.latency_ms
                    # The judge resolves the ambiguous band in either direction.
                    findings = [f for f in findings if f.tier == 3] + [f for f in findings if f.tier != 3]
                    result = self._finalize(findings, latency)
                    result.max_score = f3.score
                    result.labels = [f3.label] if f3.score >= 0.5 and f3.label != "benign" else []
                    result.judge_called = True
                    self._store(key, result)
                    return result
                except Exception as exc:
                    error = f"tier3: {exc.__class__.__name__}"

        result = self._finalize(findings, latency)
        result.judge_called = judge_called
        if error:
            result.error = error
            if self._cfg.fail_mode == "open_read_only" and read_only:
                result.fail_decision = "fail_open"
            else:
                result.fail_decision = "fail_closed"
                result.max_score = max(result.max_score, self._cfg.block_threshold)
                result.labels = sorted({*result.labels, "detector_error"})
            log.warning("detector error (%s): %s", error, result.fail_decision)
            return result  # errors are never cached
        self._store(key, result)
        return result

    def _store(self, key: str, result: DetectionResult) -> None:
        self._cache[key] = result
        if len(self._cache) > self._cfg.cache_size:
            self._cache.popitem(last=False)
