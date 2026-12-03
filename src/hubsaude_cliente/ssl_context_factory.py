"""Construção do ssl.SSLContext efetivo a partir de material de confiança do
servidor e (opcionalmente) do certificado/chave do cliente para mTLS.

- ssl.SSLContext.load_cert_chain() exige caminho de arquivo real; os
  parâmetros chegam sempre como objetos em memória (PrivateKeyTypes/
  x509.Certificate), então um arquivo temporário de vida curta é sempre
  necessário para a apresentação do certificado do cliente em mTLS.
- ssl.SSLContext(PROTOCOL_TLS_CLIENT) NÃO carrega nenhum CA
  automaticamente -- e preciso chamar load_default_certs()
  explicitamente quando não há trust anchor customizado.
"""

from __future__ import annotations

import os
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from hubsaude_cliente.defaults import DEFAULT_TLS_PROTOCOL
from hubsaude_cliente.exceptions import SmartTokenError
from hubsaude_cliente.pem_loader import check_certificate_validity, load_certificate

_TLS_VERSIONS: dict[str, ssl.TLSVersion] = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def build_ssl_context(
    *,
    server_trust_anchor_path: Path | None = None,
    trusted_cert: x509.Certificate | None = None,
    tls_protocol: str = DEFAULT_TLS_PROTOCOL,
    client_key: PrivateKeyTypes | None = None,
    client_cert: x509.Certificate | None = None,
) -> ssl.SSLContext:
    """Constrói um ssl.SSLContext configurado para o cliente HubSaude.

    Args:
        server_trust_anchor_path: caminho de um certificado PEM do servidor
            a confiar; ignorado se ``trusted_cert`` for fornecido.
        trusted_cert: certificado do servidor a confiar, já em memória; tem
            precedência sobre ``server_trust_anchor_path``.
        tls_protocol: protocolo TLS ("TLSv1.2" ou "TLSv1.3").
        client_key: chave privada do cliente, para mTLS.
        client_cert: certificado do cliente, para mTLS.

    Returns:
        Contexto SSL configurado. Quando nem ``trusted_cert`` nem
        ``server_trust_anchor_path`` são fornecidos, usa o trust store padrão
        do sistema. Quando ``client_key``/``client_cert`` estão presentes,
        habilita mTLS.

    Raises:
        SmartTokenError: se o protocolo não for suportado, ou algum
            certificado estiver fora do período de validade.
    """
    version = _resolve_tls_version(tls_protocol)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = version
    context.maximum_version = version

    _configure_trust(context, server_trust_anchor_path, trusted_cert)

    if client_key is not None and client_cert is not None:
        check_certificate_validity(client_cert, _subject_of(client_cert))
        _load_client_cert_chain(context, client_key, client_cert)

    return context


def _resolve_tls_version(tls_protocol: str) -> ssl.TLSVersion:
    try:
        return _TLS_VERSIONS[tls_protocol]
    except KeyError as exc:
        raise SmartTokenError(
            f"Protocolo TLS não suportado: {tls_protocol}. Protocolos válidos: {', '.join(_TLS_VERSIONS)}"
        ) from exc


def _configure_trust(
    context: ssl.SSLContext, server_trust_anchor_path: Path | None, trusted_cert: x509.Certificate | None
) -> None:
    if trusted_cert is not None:
        check_certificate_validity(trusted_cert, _subject_of(trusted_cert))
        context.load_verify_locations(cadata=_to_pem_str(trusted_cert))
    elif server_trust_anchor_path is not None:
        trusted = load_certificate(server_trust_anchor_path)  # já valida período de validade
        context.load_verify_locations(cadata=_to_pem_str(trusted))
    else:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)


def _load_client_cert_chain(
    context: ssl.SSLContext, client_key: PrivateKeyTypes, client_cert: x509.Certificate
) -> None:
    """Carrega o par certificado/chave do cliente no contexto TLS, via
    arquivo temporário (``ssl.SSLContext.load_cert_chain()`` exige um
    caminho de arquivo real -- não aceita a chave/certificado diretamente
    como bytes em memória).

    Higiene de segredo em memória (risco residual reconhecido): ``key_pem``
    e um objeto ``bytes`` imutável (retorno de
    ``PrivateKeyTypes.private_bytes()`` da biblioteca ``cryptography``, que
    só devolve ``bytes``, nunca ``bytearray``) e por isso NÃO pode ser
    zerado explicitamente após o uso, diferente do padrão já usado em
    outras partes desta biblioteca para senhas (``bytearray`` mutável,
    zerado após o uso -- ver ``pem_loader.clear_password``). O conteúdo
    da chave privada em texto claro permanece em memória até o coletor de
    lixo do Python decidir liberar o objeto, sem controle explícito deste
    código. Mesma limitação, documentada, já aceita para o PIN de
    ``strategy_factory.from_pkcs11`` (também ``str`` imutável) -- este é o
    equivalente para a chave privada neste ponto específico. O arquivo
    temporário em si não é o problema: é criado com permissão
    leitura/escrita apenas para o dono e removido logo em seguida, no
    ``finally``.
    """
    key_pem = client_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = client_cert.public_bytes(serialization.Encoding.PEM)
    # tempfile.mkstemp() já cria o arquivo com permissão 0o600 (leitura/
    # escrita apenas para o dono) por padrão nesta plataforma -- sem
    # necessidade de os.chmod() explícito logo em seguida.
    fd, path_str = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key_pem)
            handle.write(cert_pem)
        context.load_cert_chain(certfile=path_str)
    finally:
        os.remove(path_str)


def _to_pem_str(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _subject_of(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string()
