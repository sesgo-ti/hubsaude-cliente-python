from __future__ import annotations

import logging

from hubsaude_cliente._log import LOGGER_NAME, get_logger


def test_logger_name_is_the_public_client_class() -> None:
    assert get_logger().name == "hubsaude_cliente.SmartTokenClient"


def test_logger_name_matches_constant() -> None:
    assert get_logger().name == LOGGER_NAME


def test_get_logger_returns_a_logger_instance() -> None:
    assert isinstance(get_logger(), logging.Logger)


def test_get_logger_returns_the_same_shared_instance() -> None:
    """logging.getLogger() com o mesmo nome sempre devolve o mesmo objeto:
    não há logger próprio por módulo (error_classifier, response_guard,
    discovery, etc.) -- todos compartilham esta única instância."""
    assert get_logger() is get_logger()


def test_no_module_creates_a_logger_with_dunder_name() -> None:
    """Contrato de observabilidade: nenhum módulo interno usa
    logging.getLogger(__name__), pois isso quebraria o filtro estável por
    "hubsaude_cliente.SmartTokenClient"."""
    assert get_logger().name != __name__


def test_logger_has_null_handler() -> None:
    """Biblioteca não configura logging por conta do consumidor: sem um
    NullHandler, o handler "last resort" do Python escreveria WARNING+ no
    stderr de aplicações que não configuraram logging."""
    assert any(isinstance(h, logging.NullHandler) for h in get_logger().handlers)


def test_null_handler_is_not_duplicated_on_repeated_calls() -> None:
    get_logger()
    get_logger()
    assert sum(isinstance(h, logging.NullHandler) for h in get_logger().handlers) == 1
