"""tracewall — flight recorder and firewall for AI agents.

Records every tool call an agent makes, tracks lethal-trifecta taint across a
session, and (optionally) blocks the prompt-injection exfiltration path. One
local tool, no cloud, cross-harness by design.
"""

__version__ = "0.4.0"
