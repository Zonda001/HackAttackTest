"""Перевірки. Щоб додати свою — створіть файл, реалізуйте Check, додайте сюди."""
from guard.checks.credit_card import CreditCardCheck
from guard.checks.magic_bytes import MagicBytesCheck
from guard.checks.prompt_injection import PromptInjectionCheck
from guard.checks.zip_bomb import ZipBombCheck

ALL_CHECKS = [
    # Порядок має значення: спершу важкі no-go (бомба, фейковий файл), потім санітайзинг тексту.
    MagicBytesCheck(),
    ZipBombCheck(),
    CreditCardCheck(),
    PromptInjectionCheck(),
]

__all__ = [
    "ALL_CHECKS",
    "CreditCardCheck",
    "MagicBytesCheck",
    "PromptInjectionCheck",
    "ZipBombCheck",
]
