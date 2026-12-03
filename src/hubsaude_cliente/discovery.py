"""Descoberta do token endpoint via ``.well-known/smart-configuration``
(SMART App Launch — Backend Services, RF-09).

Colaborador interno de ``SmartTokenClient``: resolve o ``token_endpoint``
a partir de uma URL base FHIR, para os consumidores que preferem informar
``fhir_base`` em vez de um ``token_endpoint`` explícito. A exclusividade
mútua entre
``token_endpoint``/``fhir_base`` e a decisão de *quando* chamar esta
classe (uma única vez, na construção do cliente — RF-09 item 5) são
responsabilidade do builder/orquestrador (``builder.py``/``client.py``),
não deste módulo: aqui só existe a mecânica de uma resolução isolada.
Não faz parte da API pública da biblioteca (não exportado em
``__init__.py``).

O ``httpx.Client`` é recebido por injeção, nunca criado internamente —
garante que a descoberta reutiliza a mesma configuração de TLS/mTLS e os
mesmos timeouts do cliente principal (RF-09 item 3), sem duplicar essa
configuração aqui. Cada chamada gera seu próprio :class:`TraceContext`
e envia o header ``traceparent`` (mesmo contrato de correlação usado
pelo restante da lib — ver ``trace.py``); corpos de resposta de erro
são sanitizados com :func:`hubsaude_cliente.error_classifier.sanitize_error_response`
antes de compor a mensagem de exceção, para não vazar eventuais tokens
presentes num corpo de erro inesperado.
"""

from __future__ import annotations

from typing import Any, Final

import httpx

from hubsaude_cliente._log import get_logger
from hubsaude_cliente.error_classifier import sanitize_error_response
from hubsaude_cliente.exceptions import SmartTokenError
from hubsaude_cliente.trace import TraceContext
from hubsaude_cliente.url_validation import require_https_scheme

#: Caminho fixo do documento de descoberta (SMART App Launch — Backend
#: Services). Sempre relativo a raiz da URL base FHIR informada.
_SMART_CONFIGURATION_PATH: Final[str] = "/.well-known/smart-configuration"

#: Campo do documento de descoberta que contém o token endpoint.
_TOKEN_ENDPOINT_FIELD: Final[str] = "token_endpoint"

#: Logger compartilhado com o restante da lib (ver _log.py): este
#: colaborador é detalhe interno de implementação e o contrato de
#: observabilidade (filtros de log por nome da classe pública) deve
#: permanecer estável independente de como a implementação interna é
#: dividida em módulos.
_LOG = get_logger()


class SmartConfigurationDiscovery:
    """Resolve o ``token_endpoint`` a partir de uma URL base FHIR,
    consultando ``GET <fhir_base>/.well-known/smart-configuration``.

    Colaborador interno de ``SmartTokenClient``/``SmartTokenClientBuilder``;
    não faz parte da API pública da biblioteca. Não mantém estado entre
    chamadas: cada :meth:`discover_token_endpoint` e uma resolução
    independente, com seu próprio ``TraceContext``.
    """

    __slots__ = ("_http_client",)

    def __init__(self, http_client: httpx.Client) -> None:
        """Cria a descoberta sobre um ``httpx.Client`` já configurado.

        Args:
            http_client: cliente HTTP injetado pelo chamador, já
                configurado com o ``ssl_context`` (TLS/mTLS) e os
                timeouts que o cliente principal usara — esta classe
                não cria nem configura seu próprio ``httpx.Client``.
        """
        self._http_client = http_client

    def discover_token_endpoint(self, fhir_base: str) -> str:
        """Descobre o ``token_endpoint`` para a URL base FHIR informada.

        Args:
            fhir_base: URL base do servidor FHIR (sem o sufixo
                ``/.well-known/smart-configuration``, que é adicionado
                por este método). Barra final é tolerada.

        Returns:
            O ``token_endpoint`` resolvido.

        Raises:
            SmartTokenError: se a requisição falhar por erro de rede,
                se a resposta não tiver status ``200``, se o corpo não
                for JSON válido, se o campo ``token_endpoint`` estiver
                ausente, vazio ou não for uma string, ou se o
                ``token_endpoint`` descoberto não usar https (exceto
                para localhost/127.0.0.1/::1 -- ver
                ``url_validation.require_https_scheme``).
        """
        well_known_url = _build_well_known_url(fhir_base)
        trace = TraceContext.generate()
        _LOG.debug(
            "Iniciando descoberta SMART em %s traceId=%s",
            well_known_url,
            trace.trace_id,
        )

        response = self._fetch(well_known_url, trace)

        if response.status_code != 200:
            _LOG.error(
                "Falha na descoberta SMART: HTTP %s em %s traceId=%s",
                response.status_code,
                well_known_url,
                trace.trace_id,
            )
            raise SmartTokenError(
                f"Falha na descoberta de configuração SMART: HTTP {response.status_code}"
                f" em {well_known_url} (traceId={trace.trace_id})"
                f" — {sanitize_error_response(response.text)}"
            )

        payload = self._parse_json(response, well_known_url, trace)
        token_endpoint = _extract_token_endpoint(payload)
        if token_endpoint is None:
            _LOG.error(
                "Descoberta SMART sem token_endpoint em %s traceId=%s",
                well_known_url,
                trace.trace_id,
            )
            raise SmartTokenError(
                f"Documento de descoberta SMART em {well_known_url} não contém"
                f" '{_TOKEN_ENDPOINT_FIELD}' válido (traceId={trace.trace_id})"
            )

        # RF-10/RF-18: o token_endpoint devolvido
        # pelo servidor de descoberta precisa ser validado quanto ao
        # esquema, assim como um token_endpoint informado manualmente já é
        # em builder.py -- um .well-known comprometido (ou um MITM capaz de
        # responder por ele) não pode fazer este cliente enviar o
        # client_assertion (e credenciais de mTLS) para um endpoint sem TLS.
        require_https_scheme(token_endpoint, "token_endpoint descoberto")

        _LOG.debug(
            "Descoberta SMART concluída: token_endpoint=%s traceId=%s",
            token_endpoint,
            trace.trace_id,
        )
        return token_endpoint

    def _fetch(self, well_known_url: str, trace: TraceContext) -> httpx.Response:
        """Executa a requisição GET, convertendo falha de transporte em
        ``SmartTokenError``.

        Nota de escopo: ao contrário do fluxo de obtenção de token
        (``client.py``), a descoberta não classifica a falha como
        retriável/não-retriável nem tenta novamente — RF-09 trata a
        descoberta como uma resolução única na construção do cliente;
        decidir se vale reconstruir o cliente após uma falha aqui e do
        chamador.

        Args:
            well_known_url: URL completa do documento de descoberta.
            trace: contexto de trace gerado para esta chamada.

        Returns:
            Resposta HTTP recebida.

        Raises:
            SmartTokenError: se a requisição falhar por erro de rede.
        """
        try:
            return self._http_client.get(
                well_known_url,
                headers={TraceContext.TRACEPARENT_HEADER: trace.traceparent()},
            )
        except httpx.RequestError as exc:
            _LOG.error(
                "Falha de rede na descoberta SMART em %s traceId=%s: %s",
                well_known_url,
                trace.trace_id,
                exc,
            )
            raise SmartTokenError(
                f"Falha de rede ao descobrir configuração SMART em {well_known_url}" f" (traceId={trace.trace_id})",
                exc,
            )

    def _parse_json(self, response: httpx.Response, well_known_url: str, trace: TraceContext) -> Any:
        """Decodifica o corpo da resposta como JSON, convertendo falha
        de parsing em ``SmartTokenError``.

        Args:
            response: resposta HTTP com status ``200``.
            well_known_url: URL completa do documento de descoberta
                (para a mensagem de erro).
            trace: contexto de trace desta chamada (para a mensagem de
                erro).

        Returns:
            Corpo decodificado (tipo dependente do JSON recebido).

        Raises:
            SmartTokenError: se o corpo não for JSON válido.
        """
        try:
            return response.json()
        except ValueError as exc:
            _LOG.error(
                "Resposta de descoberta SMART não é JSON válido em %s traceId=%s",
                well_known_url,
                trace.trace_id,
            )
            raise SmartTokenError(
                f"Resposta de descoberta SMART em {well_known_url} não é JSON válido" f" (traceId={trace.trace_id})",
                exc,
            )


def _build_well_known_url(fhir_base: str) -> str:
    """Monta a URL do documento de descoberta a partir da URL base FHIR.

    Args:
        fhir_base: URL base do servidor FHIR, com ou sem barra final.

    Returns:
        ``<fhir_base sem barra final><_SMART_CONFIGURATION_PATH>``.
    """
    return fhir_base.rstrip("/") + _SMART_CONFIGURATION_PATH


def _extract_token_endpoint(payload: Any) -> str | None:
    """Extrai o campo ``token_endpoint`` de um documento de descoberta
    já decodificado.

    Args:
        payload: corpo JSON decodificado da resposta (tipo arbitrário —
            um documento de descoberta malformado pode não ser sequer
            um objeto).

    Returns:
        O valor de ``token_endpoint`` quando presente, não vazio e do
        tipo ``str``; ``None`` caso contrário.
    """
    if not isinstance(payload, dict):
        return None
    token_endpoint = payload.get(_TOKEN_ENDPOINT_FIELD)
    if not isinstance(token_endpoint, str) or not token_endpoint.strip():
        return None
    return token_endpoint.strip()
