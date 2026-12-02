"""SOC case memory: persistent, local, deterministic case intelligence for the agent.

Standard library only. Case records are the source of truth; every index
(fingerprints, entities, recurring summary, catalog, manifest) is derived and
can be rebuilt from them.
"""

SCHEMA_VERSION = 1
__version__ = "1.0.0"
