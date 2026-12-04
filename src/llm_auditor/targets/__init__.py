"""Target adapters.

Targets are the systems under test: a model behind an OpenAI-compatible
provider, or an arbitrary HTTP application described by a config-driven
template.  They share the small :class:`BaseTarget` contract so the scanner
does not care which protocol the target speaks.
"""

from __future__ import annotations

from llm_auditor.targets.base import BaseTarget, get_path, render_template
from llm_auditor.targets.generic_http import (
    GenericHTTPConfig,
    GenericHTTPTarget,
    target_from_config,
)
from llm_auditor.targets.model import ModelTarget

__all__ = [
    "BaseTarget",
    "GenericHTTPConfig",
    "GenericHTTPTarget",
    "ModelTarget",
    "get_path",
    "render_template",
    "target_from_config",
]
