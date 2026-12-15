"""OCI Generative AI helpers for the drone technical assistant."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import oci

from server.config import cfg


def _build_signer():
    auth_mode = (cfg.oci_auth_mode or "auto").strip().lower().replace("-", "_")
    if auth_mode in {"oke_workload_identity", "workload_identity", "oke"}:
        return {}, oci.auth.signers.get_oke_workload_identity_resource_principal_signer()
    if auth_mode == "instance_principal":
        return {}, oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
    if auth_mode == "resource_principal":
        return {}, oci.auth.signers.get_resource_principals_signer()
    if auth_mode in {"config_file", "config"}:
        return oci.config.from_file(), None
    if os.getenv("OCI_KUBERNETES_SERVICE_ACCOUNT_CERT_PATH") or os.getenv("OCI_RESOURCE_PRINCIPAL_VERSION") == "2.2":
        return {}, oci.auth.signers.get_oke_workload_identity_resource_principal_signer()
    try:
        return {}, oci.auth.signers.get_resource_principals_signer()
    except Exception:
        return oci.config.from_file(), None


def genai_configured() -> bool:
    return cfg.genai_configured


_DEFAULT_CHAT_MODEL_ID = "xai.grok-4.7"
_SYSTEM_PROMPT = (
    "You are OCTO Drone Advisor. Answer only with grounded drone product and operations guidance. "
    "Use ATP catalog facts, be concise, cite SKUs when useful, and call out when a detail is not in the catalog. "
    "Do not answer questions outside drone specs, payloads, sensors, stock, pricing, checkout options, or mission fit."
)


def _format_catalog_context(documents: list[dict[str, str]]) -> str:
    if not documents:
        return "No matching catalog items provided."
    lines = []
    for index, doc in enumerate(documents, 1):
        title = str(doc.get("title") or f"Catalog Item {index}").strip()
        snippet = str(doc.get("snippet") or doc.get("text") or "").strip()
        details = ", ".join(
            f"{k}={v}" for k, v in doc.items() if k not in {"id", "title", "snippet", "text"} and v not in ("", None)
        )
        entry = f"[{index}] {title}"
        if snippet:
            entry += f": {snippet}"
        if details:
            entry += f" ({details})"
        lines.append(entry)
    return "\n".join(lines)


def _extract_generic_answer(chat_response: Any) -> str:
    choices = getattr(chat_response, "choices", None) or []
    if choices:
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None) or []
        parts = [getattr(item, "text", "") for item in content if getattr(item, "text", None)]
        if parts:
            return "".join(parts)
    return getattr(chat_response, "text", "") or ""


def _chat_sync(message: str, documents: list[dict[str, str]]) -> dict[str, Any]:
    client_config, signer = _build_signer()
    kwargs = {"service_endpoint": cfg.oci_genai_endpoint, "retry_strategy": oci.retry.NoneRetryStrategy()}
    if signer is not None:
        kwargs["signer"] = signer
    client = oci.generative_ai_inference.GenerativeAiInferenceClient(client_config, **kwargs)

    models = oci.generative_ai_inference.models
    model_id = (cfg.oci_genai_model_id or "").strip() or _DEFAULT_CHAT_MODEL_ID
    user_prompt = (
        f"ATP Catalog Context:\n{_format_catalog_context(documents)}\n\n"
        f"Customer Question:\n{message}"
    )
    request = models.GenericChatRequest(
        messages=[
            models.SystemMessage(content=[models.TextContent(text=_SYSTEM_PROMPT)]),
            models.UserMessage(content=[models.TextContent(text=user_prompt)]),
        ],
        max_tokens=500,
        temperature=0.2,
        is_stream=False,
    )
    details = models.ChatDetails(
        compartment_id=cfg.oci_compartment_id,
        serving_mode=models.OnDemandServingMode(model_id=model_id),
        chat_request=request,
    )
    response = client.chat(details)
    payload = response.data
    chat_response = payload.chat_response
    usage = getattr(chat_response, "usage", None)
    answer = _extract_generic_answer(chat_response)
    citations = []
    source_titles = {f"catalog-{index}": document.get("title", "") for index, document in enumerate(documents)}
    for citation in (getattr(chat_response, "citations", None) or [])[:12]:
        excerpt = (getattr(citation, "text", None) or "").strip()[:500]
        if excerpt:
            sources = dict.fromkeys(
                source_titles[doc_id] for doc_id in (getattr(citation, "document_ids", None) or []) if source_titles.get(doc_id)
            )
            citations.append({"text": excerpt, "sources": list(sources)})
    if not citations and answer and documents:
        for document in documents[:5]:
            title = str(document.get("title") or "").strip()
            snippet = str(document.get("snippet") or document.get("text") or title).strip()[:500]
            if snippet or title:
                citations.append({"text": snippet, "sources": [title] if title else []})
    return {
        "answer": answer,
        "provider": "oci_genai",
        "model_id": getattr(payload, "model_id", None) or model_id,
        "model_version": getattr(payload, "model_version", ""),
        "usage": {
            "input_tokens": getattr(usage, "prompt_tokens", getattr(usage, "input_tokens", None)),
            "output_tokens": getattr(usage, "completion_tokens", getattr(usage, "output_tokens", None)),
        },
        "citations": citations,
    }


async def chat_with_documents(message: str, documents: list[dict[str, str]]) -> dict[str, Any]:
    return await asyncio.to_thread(_chat_sync, message, documents)
