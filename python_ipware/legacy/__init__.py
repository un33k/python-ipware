"""Frozen v3 algorithm (deprecated).

This subpackage preserves the exact behavior of python-ipware 3.x. It is kept
byte-for-byte stable so that projects upgrading to 4.x or 5.x can pin
``algorithm="legacy"`` and get identical results to what they had before.

The legacy engine is deprecated and will be removed in a future major release.
Constructing it emits a ``DeprecationWarning``; the frozen ``engine`` module
itself is untouched, so importing ``python_ipware.legacy.engine.IpWare``
directly bypasses the warning (that private path is not supported).

Do not "improve" this module. New behavior belongs in ``python_ipware.modern``.
"""

import os
import sys
import warnings
from types import FrameType
from typing import TYPE_CHECKING, Any, Optional

from .engine import IpWare as _V3IpWare

if TYPE_CHECKING:
    from typing_extensions import deprecated
else:

    def deprecated(_msg):  # runtime no-op; the warning is issued in __init__
        return lambda obj: obj


LEGACY_DEPRECATION_MESSAGE = (
    "The legacy engine (algorithm='legacy' / LegacyIpWare) is deprecated and will be "
    "removed in a future major release. Use the default engine: IpWare()."
)

_PACKAGE_DIR = os.path.normcase(os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + os.sep)


def _in_package(filename: str) -> bool:
    return os.path.normcase(os.path.abspath(filename)).startswith(_PACKAGE_DIR)


def _warn_deprecated() -> None:
    # Point the warning at the first caller outside python_ipware, so it is
    # attributed to user code whether it came via IpWare(...) or LegacyIpWare().
    # The walk only aims the warning; it must never stop it from being issued.
    level = 2
    getframe = getattr(sys, "_getframe", None)  # CPython/PyPy only
    if getframe is not None:
        frame: Optional[FrameType] = getframe(0)
        level = 1
        while frame is not None and _in_package(frame.f_code.co_filename):
            frame = frame.f_back
            level += 1
    warnings.warn(LEGACY_DEPRECATION_MESSAGE, DeprecationWarning, stacklevel=level)


@deprecated(LEGACY_DEPRECATION_MESSAGE)
class LegacyIpWare(_V3IpWare):
    """The frozen v3 engine. Deprecated: use ``IpWare()`` (modern)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _warn_deprecated()
        super().__init__(*args, **kwargs)


__all__ = ["LEGACY_DEPRECATION_MESSAGE", "LegacyIpWare"]
