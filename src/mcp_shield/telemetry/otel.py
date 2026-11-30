"""OpenTelemetry tracing helpers."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.trace import Tracer

from mcp_shield.config import TelemetryConfig

log = logging.getLogger(__name__)


def build_tracer(cfg: TelemetryConfig) -> Tracer:
    """Configure OTLP export when enabled and `opentelemetry-sdk` is installed, else return default tracer."""
    if cfg.enabled and cfg.otlp_endpoint:
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
                OTLPSpanExporter,
            )
            from opentelemetry.sdk.resources import Resource  # type: ignore[import-not-found]
            from opentelemetry.sdk.trace import TracerProvider  # type: ignore[import-not-found]
            from opentelemetry.sdk.trace.export import BatchSpanProcessor  # type: ignore[import-not-found]

            provider = TracerProvider(resource=Resource.create({"service.name": cfg.service_name}))
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=cfg.otlp_endpoint)))
            trace.set_tracer_provider(provider)
        except ImportError:
            log.warning("telemetry.enabled=true but opentelemetry-sdk/otlp exporter is not installed")
    return trace.get_tracer(cfg.service_name)


@contextmanager
def start_span(tracer: Tracer, name: str, **attributes: Any) -> Iterator[Any]:
    """Context manager wrapping `tracer.start_as_current_span` with safe attribute setting."""
    with tracer.start_as_current_span(name) as sp:
        for k, v in attributes.items():
            if v is not None:
                sp.set_attribute(k, str(v) if not isinstance(v, (bool, int, float, str)) else v)
        yield sp
