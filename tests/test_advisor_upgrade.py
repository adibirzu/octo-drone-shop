from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from server import assistant_service, genai_service
from server.observability import llmetry


TEMPLATES = Path(__file__).resolve().parents[1] / "server/templates"


def test_langfuse_missing_keys_or_sdk_is_a_no_op(monkeypatch):
    monkeypatch.setattr(llmetry, "_langfuse", None)
    assert llmetry._langfuse_base_url("https://orafuse.example.test/api/public") == "https://orafuse.example.test"
    assert llmetry._langfuse_base_url("https://orafuse.example.test/api/public/otel/v1/traces") == "https://orafuse.example.test"
    monkeypatch.setattr(llmetry.cfg, "langfuse_host", "https://tracing.example.test")
    monkeypatch.setattr(llmetry.cfg, "langfuse_enabled", True)
    monkeypatch.setattr(llmetry.cfg, "langfuse_public_key", "")
    monkeypatch.setattr(llmetry.cfg, "langfuse_secret_key", "")
    assert llmetry.initialize_langfuse() is None

    monkeypatch.setattr(llmetry.cfg, "langfuse_public_key", "test-public")
    monkeypatch.setattr(llmetry.cfg, "langfuse_secret_key", "test-secret")
    monkeypatch.setitem(sys.modules, "langfuse", None)
    assert llmetry.initialize_langfuse() is None
    with llmetry.langfuse_turn("session", "admin", "", "drone specs") as turn:
        with turn.observation("generation", "generation"):
            pass
    llmetry.flush_langfuse()


@pytest.mark.parametrize("capture_content", [False, True])
async def test_advisor_turn_sends_nested_safe_observations(monkeypatch, capture_content):
    spans = []
    attrs = {}

    @contextmanager
    def propagate(**values):
        attrs.update(values)
        try:
            yield
        finally:
            attrs.clear()

    def start(parent=None, **values):
        record = {"parent": parent, **attrs, **values}
        spans.append(record)
        return SimpleNamespace(
            start_observation=lambda **child: start(record["name"], **child),
            update=lambda **updates: record.update(updates),
            end=lambda: record.update(ended=True),
        )

    client = SimpleNamespace(start_observation=start, flush=MagicMock())
    monkeypatch.setattr(llmetry, "_langfuse", (client, propagate), raising=False)
    monkeypatch.setattr(llmetry.cfg, "llmetry_capture_content", capture_content)
    db = AsyncMock()
    query_result = MagicMock()
    query_result.first.return_value = True
    query_result.mappings.return_value.all.return_value = []
    db.execute.return_value = query_result

    @asynccontextmanager
    async def get_db():
        yield db

    monkeypatch.setattr(assistant_service, "get_db", get_db)
    monkeypatch.setattr(assistant_service, "genai_configured", lambda: True)
    monkeypatch.setattr(assistant_service, "chat_with_documents", AsyncMock(return_value={
        "answer": "Thermal drone information for reply@example.test",
        "provider": "oci_genai",
        "model_id": "test-model",
        "usage": {"input_tokens": 31, "output_tokens": 7},
        "citations": [{"text": "Thermal drone information", "sources": []}],
    }))
    result = await assistant_service.run_assistant_query(
        {"message": "Drone specs for contact@example.test", "session_id": "private@example.test",
         "customer_email": "contact@example.test"},
        surface="internal-service",
    )

    root, retrieval, guardrail, generation = spans
    assert root["name"] == "drone-shop-assistant"
    assert root["session_id"] and root["session_id"] != result["session_id"]
    assert root["user_id"] and "@" not in root["user_id"]
    assert [(span["parent"], span["as_type"]) for span in spans[1:]] == [
        (root["name"], "retriever"), (root["name"], "guardrail"), (root["name"], "generation"),
    ]
    assert generation["session_id"] == root["session_id"]
    assert generation["model"] == "test-model"
    assert generation["usage_details"] == {"input": 31, "output": 7, "total": 38}
    assert generation["metadata"]["feature"] == "drone_advisor"
    assert generation["metadata"]["surface"] == "internal-service"
    assert generation["metadata"]["scope_decision"] == "drone_domain_keyword"
    assert len(generation["metadata"]["oci_apm_trace_id"]) == 32
    assert all(span["ended"] for span in spans)
    assert "example.test" not in repr(spans)
    assert ("[redacted-email]" in repr(spans)) is capture_content
    assert result["citations"][0]["text"] == "Thermal drone information"
    client.flush.assert_not_called()
    llmetry.flush_langfuse()
    client.flush.assert_called_once()


def test_oci_chat_uses_provider_token_counts_and_citation_sources(monkeypatch):
    response = SimpleNamespace(data=SimpleNamespace(
        model_id=None,
        chat_response=SimpleNamespace(
            text="A catalog fact",
            usage=genai_service.oci.generative_ai_inference.models.Usage(
                prompt_tokens=24, completion_tokens=5,
            ),
            citations=[SimpleNamespace(text="A catalog fact", document_ids=["catalog-0", "unknown"])],
        ),
    ))
    client = MagicMock()
    client.chat.return_value = response
    monkeypatch.setattr(genai_service, "_build_signer", lambda: ({}, None))
    monkeypatch.setattr(genai_service.cfg, "oci_compartment_id", "synthetic-compartment")
    monkeypatch.setattr(genai_service.cfg, "oci_genai_model_id", "configured-model")
    monkeypatch.setattr(genai_service.oci.generative_ai_inference, "GenerativeAiInferenceClient", lambda *a, **k: client)

    result = genai_service._chat_sync("A drone question", [{"title": "Synthetic catalog drone"}])

    assert result["usage"] == {"input_tokens": 24, "output_tokens": 5}
    assert result["model_id"] == "configured-model"
    assert result["citations"] == [{"text": "A catalog fact", "sources": ["Synthetic catalog drone"]}]
    user_msg = client.chat.call_args.args[0].chat_request.messages[-1].content[0].text
    assert "Synthetic catalog drone" in user_msg


def test_storefront_and_advisor_expose_checkout_and_grounding_states():
    shop = (TEMPLATES / "shop.html").read_text()
    advisor = (TEMPLATES / "page.html").read_text()
    assert '<dialog class="checkout-drawer panel"' in shop
    assert 'id="checkoutCrmStatus"' in shop
    assert 'id="checkoutStatus" role="status"' in shop
    assert "renderCrmOrderStatus(result.crm_sync)" in shop
    assert 'class="spec-badge"' in shop
    assert 'id="adminAssistantCitations"' in advisor
    assert 'id="adminAssistantOutput" role="status"' in advisor
    assert "data-advisor-prompt" in advisor
    assert "renderAdvisorCitations(data.citations)" in advisor
    assert 'fetch(\'/api/admin/assistant/query\'' in advisor
    assert '<script nonce="{{ csp_nonce }}">' in shop and '<script nonce="{{ csp_nonce }}">' in advisor
