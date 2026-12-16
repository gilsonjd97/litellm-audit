"""Read-only security and governance audit of a LiteLLM proxy."""

__version__ = "2.3.1"

# Shape of results_*.json and evidence_*.json. Any incompatible change to their fields
# must bump it: --compare and external consumers rely on it.
SCHEMA = 2

USER_AGENT = "litellm-audit/%s (read-only)" % __version__
