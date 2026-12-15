from __future__ import annotations

from types import SimpleNamespace

from server import genai_service


def test_chat_sync_uses_generic_chat_request_for_grok(monkeypatch) -> None:
    captured = {}

    class _FakeTextContent:
        def __init__(self, text: str) -> None:
            self.text = text

    class _FakeSystemMessage:
        def __init__(self, content) -> None:
            self.role = "SYSTEM"
            self.content = content

    class _FakeUserMessage:
        def __init__(self, content) -> None:
            self.role = "USER"
            self.content = content

    class _FakeGenericChatRequest:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

    class _FakeChatDetails:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

    class _FakeOnDemandServingMode:
        def __init__(self, model_id: str) -> None:
            self.model_id = model_id

    class _FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            captured["client_kwargs"] = kwargs

        def chat(self, details):
            captured["details"] = details
            return SimpleNamespace(
                data=SimpleNamespace(
                    model_id="xai.grok-4.7",
                    model_version="1.0",
                    chat_response=SimpleNamespace(
                        choices=[
                            SimpleNamespace(
                                message=SimpleNamespace(
                                    content=[SimpleNamespace(text="Skydio X10 is ideal for thermal missions (SKU DRN-001).")]
                                )
                            )
                        ],
                        usage=SimpleNamespace(prompt_tokens=42, completion_tokens=15),
                    ),
                )
            )

    monkeypatch.setattr(genai_service, "_build_signer", lambda: ({}, object()))
    monkeypatch.setattr(genai_service.cfg, "oci_compartment_id", "ocid1.compartment.oc1..synth")
    monkeypatch.setattr(genai_service.cfg, "oci_genai_endpoint", "https://inference.generativeai.us-ashburn-1.oci.oraclecloud.com")
    monkeypatch.setattr(genai_service.cfg, "oci_genai_model_id", "xai.grok-4.7")
    monkeypatch.setattr(genai_service.oci.generative_ai_inference, "GenerativeAiInferenceClient", _FakeClient)
    monkeypatch.setattr(
        genai_service.oci.generative_ai_inference,
        "models",
        SimpleNamespace(
            TextContent=_FakeTextContent,
            SystemMessage=_FakeSystemMessage,
            UserMessage=_FakeUserMessage,
            GenericChatRequest=_FakeGenericChatRequest,
            ChatDetails=_FakeChatDetails,
            OnDemandServingMode=_FakeOnDemandServingMode,
            CohereChatRequest=lambda **kw: (_ for _ in ()).throw(AssertionError("CohereChatRequest must not be used")),
        ),
    )

    out = genai_service._chat_sync(
        "Which drone has thermal imaging?",
        [{"title": "Skydio X10 (DRN-001)", "snippet": "Dual thermal + 48MP zoom payload"}],
    )

    assert out["answer"] == "Skydio X10 is ideal for thermal missions (SKU DRN-001)."
    assert out["model_id"] == "xai.grok-4.7"
    assert out["usage"] == {"input_tokens": 42, "output_tokens": 15}
    req = captured["details"].kwargs["chat_request"]
    assert isinstance(req, _FakeGenericChatRequest)
    assert len(req.kwargs["messages"]) == 2
    user_text = req.kwargs["messages"][1].content[0].text
    assert "Skydio X10 (DRN-001)" in user_text
    assert "Which drone has thermal imaging?" in user_text


def test_build_signer_uses_oke_workload_identity_signer(monkeypatch) -> None:
    sentinel = object()
    monkeypatch.setattr(genai_service.cfg, "oci_auth_mode", "oke_workload_identity")
    monkeypatch.setattr(
        genai_service.oci.auth.signers,
        "get_oke_workload_identity_resource_principal_signer",
        lambda: sentinel,
    )
    cfg_dict, signer = genai_service._build_signer()
    assert cfg_dict == {}
    assert signer is sentinel

    monkeypatch.setattr(genai_service.cfg, "oci_auth_mode", "workload_identity")
    cfg_dict2, signer2 = genai_service._build_signer()
    assert cfg_dict2 == {}
    assert signer2 is sentinel
