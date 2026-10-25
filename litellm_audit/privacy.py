"""Pseudonymization of e-mail addresses for reports that leave the technical team.

The same address always yields the same pseudonym, so cross-references between keys,
users and teams, and comparisons between audits, keep working. With a secret salt
(LITELLM_AUDIT_SALT) the pseudonym cannot be reversed by hashing known addresses.
"""

import hashlib
import hmac
import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def pseudonym(address, salt=""):
    data = address.strip().lower().encode("utf-8")
    if salt:
        digest = hmac.new(salt.encode("utf-8"), data, hashlib.sha256).hexdigest()
    else:
        digest = hashlib.sha256(data).hexdigest()
    return "anon-" + digest[:10]


def pseudonymize(obj, salt=""):
    """Copy of obj with every e-mail address replaced, in keys and in values."""
    if isinstance(obj, str):
        return EMAIL.sub(lambda m: pseudonym(m.group(0), salt), obj)
    if isinstance(obj, dict):
        return {pseudonymize(k, salt): pseudonymize(v, salt) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [pseudonymize(x, salt) for x in obj]
    return obj
