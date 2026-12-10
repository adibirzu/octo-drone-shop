"""Aggregated platform status — one endpoint gives operator the
version + health of every in-cluster service.

GET /api/platform/status returns:
    {
      "services": [
        {"name":"octo-drone-shop","reachable":true,"image_tag":"...","ready":true},
        {"name":"enterprise-crm-portal","reachable":true,...},
        ...
      ],
      "overall_ok": true
    }

Consumers:
- Operators (curl from laptop during cutover).
- Rollout validator — sanity check every service in one shot.
- Workshop Lab 01 (smoke).
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import httpx
from fastapi import APIRouter

logger = logging.getLogger(__name__)

router = APIRouter(tags=["meta"])


# Workshop services are probed only when their URLs are explicitly configured.
_OPTIONAL_SERVICES = (
    "octo-load-control",
    "octo-remediator",
    "octo-object-pipeline",
    "octo-otel-gateway",
)

# Map of service name → in-cluster base URL. None marks services with no
# HTTP surface. An empty URL in OCTO_PLATFORM_STATUS_TARGETS disables a probe.
_DEFAULT_TARGETS: dict[str, str | None] = {
    "octo-drone-shop": "http://localhost:8080",
    "enterprise-crm-portal": "http://enterprise-crm-portal.enterprise-crm.svc.cluster.local:8080",
    **dict.fromkeys(_OPTIONAL_SERVICES, ""),
    "octo-async-worker": None,
    "octo-cache": None,
    "octo-traffic-generator": None,
    "octo-browser-runner": None,
    "octo-edge-fuzz": None,
}


def _targets() -> dict[str, str | None]:
    overrides = os.getenv("OCTO_PLATFORM_STATUS_TARGETS", "")
    if not overrides:
        return _DEFAULT_TARGETS
    # Format: name1=url1,name2=url2,...
    out = dict(_DEFAULT_TARGETS)
    for chunk in overrides.split(","):
        if "=" in chunk:
            n, u = chunk.split("=", 1)
            url = u.strip()
            out[n.strip()] = "" if url == '""' else url
    return out


async def _probe(name: str, base: str | None) -> dict[str, Any]:
    if base is None:
        return {"name": name, "reachable": False, "reason": "no-http-surface"}
    if not base:
        reason = "optional-not-deployed" if name in _OPTIONAL_SERVICES else "disabled"
        return {"name": name, "reachable": False, "reason": reason}
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            # Try /api/version first (richer), fall back to /health
            for path in ("/api/version", "/health", "/ready", "/"):
                try:
                    r = await client.get(f"{base}{path}")
                    if r.status_code < 500:
                        body: dict[str, Any] = {}
                        try:
                            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                        except Exception:
                            body = {}
                        return {
                            "name": name,
                            "reachable": True,
                            "status_code": r.status_code,
                            "path": path,
                            "image_tag": body.get("image_tag", ""),
                            "git_sha": body.get("git_sha", ""),
                            "schema_version": body.get("schema_version", ""),
                        }
                except httpx.HTTPError:
                    continue
    except Exception as exc:
        return {"name": name, "reachable": False, "error": str(exc)}
    return {"name": name, "reachable": False, "error": "no route returned"}


@router.get("/api/platform/status")
async def platform_status() -> dict[str, Any]:
    targets = _targets()
    results = await asyncio.gather(*(_probe(n, u) for n, u in targets.items()))
    reachable_with_http = [r for r in results if r.get("reachable")]
    expected = [n for n, u in targets.items() if u]
    overall_ok = len(reachable_with_http) == len(expected)
    return {
        "services": results,
        "overall_ok": overall_ok,
        "summary": {
            "total": len(results),
            "reachable": len(reachable_with_http),
            "expected_with_http": len(expected),
        },
    }
