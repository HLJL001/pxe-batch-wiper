"""HTTPS + mTLS Control Server HTTP client for Agent (PRD §8.1.8, §8.2)."""

from __future__ import annotations

import ssl
from typing import Any

import httpx

from wipe_agent.config import AgentConfig
from wipe_common.schemas import (
    AgentAuthPollResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    PreExecVerifyRequest,
    PreExecVerifyResponse,
)
from wipe_common.schemas_m4_m5 import (
    DiskProgressUpdateRequest,
    DiskReportUploadRequest,
    DiskReportUploadResponse,
)


class ServerUnreachableError(RuntimeError):
    """Raised when the control server cannot be reached.

    PRD §8.1.8: When server is unreachable, client MUST ONLY wait/retry or exit safely;
    NEVER initiate any disk wipe.
    """


class ControlServerClient:
    """HTTPS/mTLS client for Agent <-> Control Server communication."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        config.validate()
        self._config = config

        verify: bool | str | ssl.SSLContext = True
        cert: tuple[str, str] | None = None

        if config.ca_cert_path is not None:
            verify = str(config.ca_cert_path)
        if config.client_cert_path is not None and config.client_key_path is not None:
            cert = (str(config.client_cert_path), str(config.client_key_path))

        kwargs: dict[str, Any] = {
            "base_url": config.server_url,
            "timeout": config.http_timeout_seconds,
            "headers": {"User-Agent": "pxe-batch-wiper-agent/0.3.0-m3"},
        }
        if transport is not None:
            kwargs["transport"] = transport
        else:
            kwargs["verify"] = verify
            if cert is not None:
                kwargs["cert"] = cert

        self._client = httpx.Client(**kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ControlServerClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            resp = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise ServerUnreachableError(f"服务端不可达 ({method} {path}): {exc}") from exc
        if resp.status_code >= 500:
            raise ServerUnreachableError(f"服务端返回 5xx 错误 ({resp.status_code}): {resp.text[:200]}")
        resp.raise_for_status()
        return resp

    def register(self, req: AgentRegisterRequest) -> AgentRegisterResponse:
        resp = self._request("POST", "/api/v1/agent/register", json=req.model_dump(mode="json"))
        return AgentRegisterResponse.model_validate(resp.json())

    def heartbeat(self, req: AgentHeartbeatRequest) -> AgentHeartbeatResponse:
        resp = self._request("POST", "/api/v1/agent/heartbeat", json=req.model_dump(mode="json"))
        return AgentHeartbeatResponse.model_validate(resp.json())

    def poll_authorization(
        self,
        *,
        device_id: str,
        task_id: str,
        boot_id: str,
    ) -> AgentAuthPollResponse:
        resp = self._request(
            "GET",
            "/api/v1/agent/authorization/poll",
            params={"device_id": device_id, "task_id": task_id, "boot_id": boot_id},
        )
        return AgentAuthPollResponse.model_validate(resp.json())

    def report_pre_exec_verification(self, req: PreExecVerifyRequest) -> PreExecVerifyResponse:
        resp = self._request(
            "POST",
            "/api/v1/agent/authorization/verify-pre-exec",
            json=req.model_dump(mode="json"),
        )
        return PreExecVerifyResponse.model_validate(resp.json())

    def report_progress(self, req: DiskProgressUpdateRequest) -> dict[str, Any]:
        resp = self._request(
            "POST",
            "/api/v1/agent/progress",
            json=req.model_dump(mode="json"),
        )
        return resp.json()

    def upload_disk_report(self, req: DiskReportUploadRequest) -> DiskReportUploadResponse:
        resp = self._request(
            "POST",
            "/api/v1/agent/reports/upload",
            json=req.model_dump(mode="json"),
        )
        return DiskReportUploadResponse.model_validate(resp.json())
