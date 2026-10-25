"""Wording helpers shared by the modules."""


def plural(n, one, many):
    return "%d %s" % (n, one if n == 1 else many)
