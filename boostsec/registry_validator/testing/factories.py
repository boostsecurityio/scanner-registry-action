"""Factories."""

from typing import cast

from polyfactory import Use
from polyfactory.factories.pydantic_factory import ModelFactory

from boostsec.registry_validator.models import RuleRealmNamespace, ScannerNamespace
from boostsec.registry_validator.schema import (
    ModuleSchema,
    RuleSchema,
    RulesDbSchema,
    ScanType,
    ServerSideModuleSchema,
)


class ModuleSchemaFactory(ModelFactory[ModuleSchema]):
    """Factory."""

    scan_types = Use(lambda: cast(list[ScanType], [ScanType.SAST]))


class ServerSideModuleSchemaFactory(ModelFactory[ServerSideModuleSchema]):
    """Factory."""


class RuleSchemaFactory(ModelFactory[RuleSchema]):
    """Factory."""

    categories = Use(lambda: ["ALL"])
    ref = Use(lambda: "https://example.org")


class RulesDbSchemaFactory(ModelFactory[RulesDbSchema]):
    """Factory."""

    imports = Use(lambda: None)
    rules = Use(lambda: None)
    default = Use(lambda: None)


class ScannerNamespaceFactory(ModelFactory[ScannerNamespace]):
    """Factory."""

    rules = Use(lambda: cast(RuleSchema, {}))
    imports = Use(lambda: cast(list[str], []))
    default = Use(lambda: None)
    updated = Use(lambda: False)


class RuleRealmNamespaceFactory(ModelFactory[RuleRealmNamespace]):
    """Factory."""

    rules = Use(lambda: cast(RuleSchema, {}))
    imports = Use(lambda: cast(list[str], []))
    default = Use(lambda: None)
    updated = Use(lambda: False)
