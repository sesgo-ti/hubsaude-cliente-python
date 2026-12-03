"""Biblioteca cliente Python do HubSaude para obtenção de access tokens
SMART Backend Services (``client_credentials`` + ``private_key_jwt``,
RFC 7523).

O ponto de entrada é ``hubsaude_cliente.builder.SmartTokenClientBuilder``,
que produz um ``hubsaude_cliente.client.SmartTokenClient`` já validado
(fail-fast) e pronto para assinar o ``client_assertion`` com o material
criptográfico do estabelecimento e negociar o token no authorization
server. O pacote reúne os colaboradores dessa jornada: estratégias de
assinatura (``SigningStrategy``), carga e validação de material PEM,
tolerância a falhas com retry exponencial, salvaguardas de sanidade da
resposta do token endpoint, configuração TLS/mTLS (via
``TlsContextProvider``, port em ``ports.py`` que abstrai de onde vem o
``ssl.SSLContext`` pronto) e propagação de contexto de trace W3C.

``SmartTokenClientBuilder``/``SmartTokenClient`` não são reexportados
aqui -- consumidores importam de ``hubsaude_cliente.builder``/
``hubsaude_cliente.client`` diretamente (mesma convenção já usada pelos
demais colaboradores internos desta lib).

A biblioteca é distribuída para consumidores externos; suas exceções de
domínio (``SmartTokenError``) não devem vazar detalhes de
credenciais.
"""

from __future__ import annotations

from hubsaude_cliente.exceptions import SmartTokenError
from hubsaude_cliente.ports import SigningStrategy
from hubsaude_cliente.settings import ResolvedSigning, SigningSettings
from hubsaude_cliente.tls_settings import TlsSettings
from hubsaude_cliente.trace import TraceContext

__all__: list[str] = [
    "ResolvedSigning",
    "SigningSettings",
    "SigningStrategy",
    "SmartTokenError",
    "TlsSettings",
    "TraceContext",
]
