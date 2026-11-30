"""Runtime A2B verification against an isolated, locally started copy of an application with synthetic data.

Only loopback targets are accepted. A run needs the SHA-256 of the displayed plan as approval, test
credentials never appear in the plan (they are read from the environment of the isolated machine), and
the evidence keeps statuses and whether the synthetic marker was returned, never response bodies.
"""
