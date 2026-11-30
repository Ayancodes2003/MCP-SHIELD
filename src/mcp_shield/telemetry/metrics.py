"""In-process Prometheus-compatible metrics registry."""

from __future__ import annotations

import threading
from collections import defaultdict

_LATENCY_BUCKETS = (0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class MetricsRegistry:
    """Thread-safe counters, histogram, and gauge rendered in Prometheus text format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: dict[tuple[str, str], int] = defaultdict(int)
        self.detections: dict[tuple[str, str], int] = defaultdict(int)
        self.judge_calls: int = 0
        self.taint_blocks: int = 0
        self.rug_pulls: int = 0
        self.approvals_pending: int = 0
        self._lat_buckets: list[int] = [0] * (len(_LATENCY_BUCKETS) + 1)
        self._lat_sum: float = 0.0
        self._lat_count: int = 0

    def record_request(self, decision: str, tool: str, latency_s: float) -> None:
        with self._lock:
            self.requests[(decision, tool)] += 1
            self._lat_sum += max(0.0, latency_s)
            self._lat_count += 1
            for idx, bound in enumerate(_LATENCY_BUCKETS):
                if latency_s <= bound:
                    self._lat_buckets[idx] += 1
            self._lat_buckets[-1] += 1

    def record_detection(self, tier: int, label: str) -> None:
        with self._lock:
            self.detections[(str(tier), label)] += 1

    def inc_judge(self) -> None:
        with self._lock:
            self.judge_calls += 1

    def inc_taint_block(self) -> None:
        with self._lock:
            self.taint_blocks += 1

    def inc_rug_pull(self) -> None:
        with self._lock:
            self.rug_pulls += 1

    def set_approvals_pending(self, count: int) -> None:
        with self._lock:
            self.approvals_pending = max(0, count)

    def render_prometheus(self) -> str:
        """Render all metrics in Prometheus 0.0.4 text exposition format."""
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP mcp_requests_total Total MCP tools/call requests by decision and tool.")
            lines.append("# TYPE mcp_requests_total counter")
            for (decision, tool), count in sorted(self.requests.items()):
                lines.append(f'mcp_requests_total{{decision="{_esc(decision)}",tool="{_esc(tool)}"}} {count}')

            lines.append("# HELP detections_total Detection findings by tier and label.")
            lines.append("# TYPE detections_total counter")
            for (tier, label), count in sorted(self.detections.items()):
                lines.append(f'detections_total{{tier="{_esc(tier)}",label="{_esc(label)}"}} {count}')

            lines.append("# HELP gateway_latency_seconds Gateway request latency in seconds.")
            lines.append("# TYPE gateway_latency_seconds histogram")
            for idx, bound in enumerate(_LATENCY_BUCKETS):
                lines.append(f'gateway_latency_seconds_bucket{{le="{bound}"}} {self._lat_buckets[idx]}')
            lines.append(f'gateway_latency_seconds_bucket{{le="+Inf"}} {self._lat_buckets[-1]}')
            lines.append(f"gateway_latency_seconds_sum {self._lat_sum:.6f}")
            lines.append(f"gateway_latency_seconds_count {self._lat_count}")

            lines.append("# HELP judge_calls_total Total Tier 3 LLM judge invocations.")
            lines.append("# TYPE judge_calls_total counter")
            lines.append(f"judge_calls_total {self.judge_calls}")

            lines.append("# HELP taint_blocks_total Total calls blocked by session taint policy.")
            lines.append("# TYPE taint_blocks_total counter")
            lines.append(f"taint_blocks_total {self.taint_blocks}")

            lines.append("# HELP rug_pulls_total Total rug-pull events detected.")
            lines.append("# TYPE rug_pulls_total counter")
            lines.append(f"rug_pulls_total {self.rug_pulls}")

            lines.append("# HELP approvals_pending Current pending human approvals.")
            lines.append("# TYPE approvals_pending gauge")
            lines.append(f"approvals_pending {self.approvals_pending}")
        return "\n".join(lines) + "\n"
