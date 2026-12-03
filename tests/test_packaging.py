"""Contrato de empacotamento: o que a distribuição precisa carregar para
os consumidores, além do código."""

from __future__ import annotations

from importlib.resources import files


def test_package_ships_py_typed_marker() -> None:
    """PEP 561: sem o marcador ``py.typed``, mypy/pyright de quem instala a
    lib ignoram as anotações de tipo (o pacote é tratado como não tipado)."""
    assert files("hubsaude_cliente").joinpath("py.typed").is_file()
